"""Import metadata-only security events from Suricata EVE JSON."""
import hashlib
import json
import logging
import os
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from .anomaly import parse_allowed
from .db import now_iso

log = logging.getLogger("netmon.events")

SURICATA_TYPES = {"alert", "drop", "flow", "http"}
SEVERITY = {1: "critical", 2: "high", 3: "medium", 4: "low"}


def _event_time(value):
    if value is None:
        return now_iso()
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, timezone.utc).astimezone().isoformat(timespec="seconds")
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.astimezone()
        return parsed.astimezone().isoformat(timespec="seconds")
    except (TypeError, ValueError, OverflowError, OSError):
        return now_iso()


def _integer(value):
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def record_web_event(db, event_type, src_ip, dest_port, suspicious=False, reason=None):
    """Record a NetMon login result without storing the submitted username or password."""
    fingerprint = "web:" + uuid.uuid4().hex
    db.execute(
        "INSERT OR IGNORE INTO security_events(fingerprint, occurred_at, source, event_type, "
        "src_ip, dest_port, proto, severity, category, suspicious, reason) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (fingerprint, now_iso(), "web", event_type, src_ip, _integer(dest_port), "http",
         "medium" if suspicious else "info", "authentication", int(suspicious), reason),
    )
    row = db.query("SELECT id FROM security_events WHERE fingerprint=?", (fingerprint,), one=True)
    if row:
        from .behavior_model import score_event
        score_event(db, row["id"])


class SuricataEveMonitor:
    """Follow an EVE JSON file and persist selected connection metadata."""

    def __init__(self, db, poll_interval=2):
        self.db = db
        self.poll_interval = poll_interval
        self._stop = threading.Event()
        self._thread = None
        self._last_purge = 0
        self._known_cache = ({}, 0)

    def start(self):
        if self._thread and self._thread.is_alive():
            return self._thread
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="netmon-eve-monitor", daemon=True)
        self._thread.start()
        return self._thread

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.wait(self.poll_interval):
            path = (self.db.get_setting("suricata_eve_path", "") or "").strip()
            if not path:
                continue
            try:
                self._read_new_events(path)
                self._purge_old_events()
            except Exception:  # noqa: BLE001
                log.exception("Gagal membaca log Suricata EVE")

    def _read_new_events(self, path):
        try:
            stat = os.stat(path)
            if not os.path.isfile(path) or not os.access(path, os.R_OK):
                return
        except OSError:
            return

        cursor = self.db.get_setting("suricata_eve_cursor", {}) or {}
        if (cursor.get("path") != path or cursor.get("inode") != stat.st_ino
                or stat.st_size < int(cursor.get("offset", 0))):
            offset = 0
        else:
            offset = int(cursor.get("offset", 0))

        new_offset = offset
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as stream:
                stream.seek(offset)
                # Bound work per poll so a large log backlog does not block Flask.
                for _ in range(1000):
                    line_start = stream.tell()
                    line = stream.readline()
                    if not line:
                        break
                    if not line.endswith("\n"):
                        stream.seek(line_start)
                        break  # retry this partial line on the next poll
                    new_offset = stream.tell()
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(event, dict):
                        self._store_eve_event(event)
        except OSError:
            return

        if new_offset != offset or cursor.get("path") != path or cursor.get("inode") != stat.st_ino:
            self.db.set_setting("suricata_eve_cursor", {
                "path": path, "inode": stat.st_ino, "offset": new_offset,
            })

    def _known_devices(self):
        cached, expires = self._known_cache
        if time.time() < expires:
            return cached
        known = self.db.assets_map()
        last = self.db.last_successful_scan()
        if last:
            for row in self.db.query("SELECT ip FROM hosts WHERE scan_id=?", (last["id"],)):
                known.setdefault(row["ip"], None)
        self._known_cache = (known, time.time() + 30)
        return known

    def _store_eve_event(self, event):
        event_type = event.get("event_type")
        if event_type not in SURICATA_TYPES:
            return

        src_ip = event.get("src_ip")
        dest_ip = event.get("dest_ip")
        src_port = _integer(event.get("src_port"))
        dest_port = _integer(event.get("dest_port"))
        proto = (event.get("proto") or "").upper()[:16] or None
        occurred_at = _event_time(event.get("timestamp"))
        alert = event.get("alert") if isinstance(event.get("alert"), dict) else {}
        signature = str(alert.get("signature") or "")[:500] or None
        category = str(alert.get("category") or ("http" if event_type == "http" else "network"))[:120]
        verdict = event.get("verdict") if isinstance(event.get("verdict"), dict) else {}
        action = str(alert.get("action") or verdict.get("action") or "")[:40] or None
        raw_severity = _integer(alert.get("severity"))
        severity = SEVERITY.get(raw_severity, "medium" if event_type == "drop" else "info")
        suspicious = event_type in {"alert", "drop"}
        reason = (signature if event_type == "alert" else
                  "Suricata melaporkan paket diblokir." if event_type == "drop" else None)

        devices = self._known_devices()
        # Flow records are useful here when they target an inventoried or recently scanned device.
        # Alert records are kept even before an inventory baseline exists.
        if event_type in {"flow", "http"} and dest_ip not in devices:
            return

        asset = self.db.assets_map().get(dest_ip)
        if event_type == "flow" and asset and asset.get("allowed_ports"):
            allowed = parse_allowed(asset["allowed_ports"])
            if dest_port is not None and allowed and (dest_port, (proto or "tcp").lower()) not in allowed:
                suspicious = True
                severity = "medium"
                reason = f"Port tujuan {dest_port}/{(proto or 'tcp').lower()} tidak ada di daftar port aset yang diizinkan."

        flow_id = event.get("flow_id")
        signature_id = alert.get("signature_id")
        tx_id = event.get("tx_id")
        fingerprint_data = "|".join(str(v or "") for v in (
            occurred_at, event_type, flow_id, signature_id, tx_id, src_ip, src_port,
            dest_ip, dest_port, proto, signature,
        ))
        fingerprint = "suricata:" + hashlib.sha256(fingerprint_data.encode("utf-8")).hexdigest()
        row_id = self.db.execute(
            "INSERT OR IGNORE INTO security_events(fingerprint, occurred_at, source, event_type, "
            "src_ip, src_port, dest_ip, dest_port, proto, severity, category, signature, action, suspicious, reason) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (fingerprint, occurred_at, "suricata", event_type, src_ip, src_port, dest_ip, dest_port,
             proto, severity, category, signature, action, int(suspicious), reason),
        )
        if not row_id:
            return

        if event_type == "flow" and not suspicious and src_ip and dest_ip and dest_port is not None:
            # Retain the explicit scanner rule alongside the learned baseline model.
            try:
                window_start = (datetime.fromisoformat(occurred_at) - timedelta(seconds=60)).isoformat(timespec="seconds")
            except ValueError:
                window_start = None
            if window_start:
                recent = self.db.query(
                    "SELECT COUNT(DISTINCT dest_ip || ':' || dest_port) AS ports, COUNT(*) AS attempts "
                    "FROM security_events WHERE source='suricata' AND event_type='flow' "
                    "AND src_ip=? AND occurred_at>=? AND occurred_at<=?",
                    (src_ip, window_start, occurred_at), one=True)
                ports, attempts = recent["ports"], recent["attempts"]
                if ports >= 8 or attempts >= 12:
                    reason = (f"Pola percobaan koneksi berulang dalam 60 detik: {ports} tujuan-port berbeda."
                              if ports >= 8 else
                              f"Pola percobaan koneksi berulang dalam 60 detik: {attempts} koneksi.")
                    self.db.execute(
                        "UPDATE security_events SET suspicious=1, severity='high', reason=? WHERE id=?",
                        (reason, row_id),
                    )

        from .behavior_model import score_event
        score_event(self.db, row_id)

    def _purge_old_events(self):
        now = time.time()
        if now - self._last_purge < 3600:
            return
        days = max(1, int(self.db.get_setting("security_event_retention_days", 30)))
        self.db.execute(
            "DELETE FROM security_events WHERE julianday('now') - julianday(occurred_at) > ?",
            (days,),
        )
        self._last_purge = now
