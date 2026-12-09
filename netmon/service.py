"""Orkestrasi satu siklus scan + penjadwal berkala (thread latar belakang)."""
import logging
import os
import threading
import time

from . import alerts, anomaly, scanner
from .db import now_iso
from .event_monitor import SuricataEveMonitor

log = logging.getLogger("netmon.service")


class ScanService:
    def __init__(self, db):
        self.db = db
        self._lock = threading.Lock()      # mencegah dua scan berjalan bersamaan
        self._stop = threading.Event()
        self._wake = threading.Event()
        self.next_run_at = None
        self.mock = os.environ.get("NETMON_MOCK") == "1"
        self.event_monitor = SuricataEveMonitor(db)

    @property
    def running(self):
        return self._lock.locked()

    # ------------------------------------------------------------------
    def run_scan(self, trigger="schedule"):
        if not self._lock.acquire(blocking=False):
            log.info("Scan dilewati: scan lain masih berjalan.")
            return None
        try:
            return self._run_scan(trigger)
        finally:
            self._lock.release()

    def _run_scan(self, trigger, xml_text=None):
        """xml_text: hasil Nmap yang sudah jadi (dipakai pengisi data demo); None = pindai sungguhan."""
        db = self.db
        targets = db.get_setting("targets", "")
        args = db.get_setting("nmap_args", "")
        started = time.time()
        scan_id = db.execute(
            "INSERT INTO scans(started_at, status, trigger, targets, nmap_args) VALUES(?,?,?,?,?)",
            (now_iso(), "running", trigger, targets, args))
        log.info("Scan #%s dimulai (%s) target=%s", scan_id, trigger, targets)
        try:
            if xml_text is None and self.mock:
                from .mock import generate_xml
                xml_text = generate_xml()
            elif xml_text is None:
                xml_text, _cmd = scanner.run_nmap(
                    targets, args, timeout_sec=int(db.get_setting("scan_timeout_sec", 1500)))
            hosts = scanner.parse_nmap_xml(xml_text)
        except Exception as e:  # noqa: BLE001
            err = str(e)
            db.execute("UPDATE scans SET status='failed', finished_at=?, error=?, duration_sec=? WHERE id=?",
                       (now_iso(), err, time.time() - started, scan_id))
            log.error("Scan #%s gagal: %s", scan_id, err)
            a = {"type": "SCAN_FAILED", "severity": "high", "ip": None, "port": None,
                 "title": "Scan jaringan gagal dijalankan", "detail": err}
            new = self._store_anomalies(scan_id, [a])
            alerts.dispatch(db, new, scan_id)
            return scan_id

        db.save_scan_results(scan_id, hosts)
        open_ports = sum(1 for h in hosts for p in h["ports"] if p["state"] == "open")

        prev = db.last_successful_scan(before_id=scan_id)
        current_snap = db.scan_snapshot(scan_id)
        prev_snap = db.scan_snapshot(prev["id"]) if prev else None
        history = [r["host_count"] for r in db.query(
            "SELECT host_count FROM scans WHERE status='success' AND id<? ORDER BY id DESC LIMIT 6",
            (scan_id,))]
        found = anomaly.detect(current_snap, prev_snap, db.assets_map(), history,
                               spike_pct=int(db.get_setting("host_spike_pct", 30)))
        new = self._store_anomalies(scan_id, found)
        self._auto_resolve(current_snap, found)

        db.execute(
            "UPDATE scans SET status='success', finished_at=?, host_count=?, open_port_count=?, "
            "anomaly_count=?, duration_sec=?, raw_xml=? WHERE id=?",
            (now_iso(), len(hosts), open_ports, len(found), time.time() - started,
             xml_text if db.get_setting("keep_raw_xml", True) else None, scan_id))
        log.info("Scan #%s selesai: %d host, %d port terbuka, %d anomali (%d baru)",
                 scan_id, len(hosts), open_ports, len(found), len(new))

        if new:
            alerts.dispatch(db, new, scan_id)
        db.purge_old(int(db.get_setting("retention_days", 90)))
        return scan_id

    def _store_anomalies(self, scan_id, found):
        """Simpan anomali. Jika anomali yang sama (type+ip+port) masih 'open'/'acknowledged',
        cukup perbarui last_seen agar tidak membanjiri notifikasi tiap 30 menit."""
        new = []
        ts = now_iso()
        for a in found:
            existing = self.db.query(
                "SELECT id FROM anomalies WHERE type=? AND ip IS ? AND port IS ? "
                "AND status IN ('open','acknowledged') ORDER BY id DESC LIMIT 1",
                (a["type"], a["ip"], a["port"]), one=True)
            if existing and a["type"] not in ("HOST_COUNT_SPIKE", "SCAN_FAILED"):
                self.db.execute(
                    "UPDATE anomalies SET last_seen=?, occurrences=occurrences+1, scan_id=?, detail=? WHERE id=?",
                    (ts, scan_id, a["detail"], existing["id"]))
                continue
            aid = self.db.execute(
                "INSERT INTO anomalies(scan_id, first_seen, last_seen, type, severity, ip, port, title, detail) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (scan_id, ts, ts, a["type"], a["severity"], a["ip"], a["port"], a["title"], a["detail"]))
            new.append({**a, "id": aid})
        return new

    def _auto_resolve(self, current_snap, current_anomalies=None):
        """Tutup otomatis anomali 'HOST_DOWN' jika host kembali, dan anomali port
        (port mencurigakan/pelanggaran kebijakan) jika port sudah tidak terbuka lagi."""
        rows = self.db.query("SELECT id, type, ip, port FROM anomalies WHERE status!='resolved' "
                             "AND type IN ('HOST_DOWN','SUSPICIOUS_PORT','POLICY_VIOLATION','UNKNOWN_DEVICE','PORT_CLOSED','HOST_ANOMALY')")
        for r in rows:
            gone = False
            if r["type"] == "HOST_DOWN":
                gone = r["ip"] in current_snap
            elif r["type"] == "UNKNOWN_DEVICE":
                gone = r["ip"] in self.db.assets_map()
            elif r["type"] == "HOST_ANOMALY":
                gone = current_anomalies is not None and not any(
                    a["type"] == "HOST_ANOMALY" and a["ip"] == r["ip"]
                    for a in current_anomalies)
            elif r["type"] == "PORT_CLOSED":
                ports = current_snap.get(r["ip"], {}).get("ports", {})
                gone = any(k[0] == r["port"] for k in ports)   # port aktif kembali
            else:
                ports = current_snap.get(r["ip"], {}).get("ports", {})
                gone = not any(k[0] == r["port"] for k in ports)
            if gone:
                self.db.execute(
                    "UPDATE anomalies SET status='resolved', handled_by='sistem', handled_at=?, "
                    "note=COALESCE(note,'') || 'Selesai otomatis: kondisi sudah normal kembali.' WHERE id=?",
                    (now_iso(), r["id"]))

    # ------------------------------------------------------------------
    def start(self):
        self.start_event_monitor()
        t = threading.Thread(target=self._loop, name="netmon-scheduler", daemon=True)
        t.start()
        return t

    def start_event_monitor(self):
        """Start event collection without enabling scheduled Nmap scans."""
        return self.event_monitor.start()

    def stop(self):
        self._stop.set()
        self._wake.set()
        self.event_monitor.stop()

    def trigger_now(self):
        """Start a manual scan atomically; False means a scan is already active."""
        if not self._lock.acquire(blocking=False):
            return False

        def worker():
            try:
                self._run_scan("manual")
            except Exception:  # noqa: BLE001
                log.exception("Kesalahan tak terduga saat scan manual")
            finally:
                self._lock.release()

        thread = threading.Thread(target=worker, name="netmon-manual-scan", daemon=True)
        try:
            thread.start()
        except Exception:
            self._lock.release()
            raise
        return True

    def reschedule(self):
        self._wake.set()

    def _loop(self):
        delay = 5  # scan pertama 5 detik setelah aplikasi menyala
        while not self._stop.is_set():
            self.next_run_at = time.time() + delay
            if self._wake.wait(timeout=delay):
                self._wake.clear()
                if self._stop.is_set():
                    break
                delay = self._interval()   # pengaturan interval berubah: hitung ulang dari sekarang
                continue
            if not self.db.get_setting("scheduler_enabled", True):
                delay = 60
                continue
            try:
                self.run_scan("schedule")
            except Exception:  # noqa: BLE001
                log.exception("Kesalahan tak terduga saat scan terjadwal")
            delay = self._interval()

    def _interval(self):
        return max(5, int(self.db.get_setting("interval_minutes", 30))) * 60
