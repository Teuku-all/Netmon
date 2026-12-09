"""Lapisan database SQLite untuk NetMon."""
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,            -- running | success | failed
    trigger TEXT NOT NULL,           -- schedule | manual
    targets TEXT NOT NULL,
    nmap_args TEXT NOT NULL,
    host_count INTEGER DEFAULT 0,
    open_port_count INTEGER DEFAULT 0,
    anomaly_count INTEGER DEFAULT 0,
    duration_sec REAL,
    error TEXT,
    raw_xml TEXT
);

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    mac TEXT,
    vendor TEXT,
    hostname TEXT,
    os_guess TEXT,
    state TEXT
);
CREATE INDEX IF NOT EXISTS idx_hosts_scan ON hosts(scan_id);
CREATE INDEX IF NOT EXISTS idx_hosts_ip ON hosts(ip);

CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    state TEXT NOT NULL,
    service TEXT,
    product TEXT,
    version TEXT
);
CREATE INDEX IF NOT EXISTS idx_ports_scan ON ports(scan_id);

CREATE TABLE IF NOT EXISTS anomalies (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    occurrences INTEGER DEFAULT 1,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,          -- info | low | medium | high | critical
    ip TEXT,
    port INTEGER,
    title TEXT NOT NULL,
    detail TEXT,
    status TEXT NOT NULL DEFAULT 'open',  -- open | acknowledged | resolved
    handled_by TEXT,
    handled_at TEXT,
    note TEXT,
    alerted INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_anom_status ON anomalies(status);
CREATE INDEX IF NOT EXISTS idx_anom_key ON anomalies(type, ip, port);

CREATE TABLE IF NOT EXISTS assets (
    ip TEXT PRIMARY KEY,
    mac TEXT,
    label TEXT,
    owner TEXT,
    critical INTEGER DEFAULT 0,
    allowed_ports TEXT,              -- contoh: "22/tcp,80/tcp,443/tcp" ; kosong = tidak dibatasi
    notes TEXT,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS alert_log (
    id INTEGER PRIMARY KEY,
    sent_at TEXT NOT NULL,
    channel TEXT NOT NULL,
    success INTEGER NOT NULL,
    message TEXT,
    error TEXT
);

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    occurred_at TEXT NOT NULL,
    source TEXT NOT NULL,              -- suricata | web
    event_type TEXT NOT NULL,
    src_ip TEXT,
    src_port INTEGER,
    dest_ip TEXT,
    dest_port INTEGER,
    proto TEXT,
    severity TEXT NOT NULL DEFAULT 'info',
    category TEXT,
    signature TEXT,
    action TEXT,
    suspicious INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    ml_score REAL,
    ml_suspicious INTEGER NOT NULL DEFAULT 0,
    ml_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_security_event_time ON security_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_security_event_source ON security_events(src_ip, dest_ip, dest_port);
CREATE INDEX IF NOT EXISTS idx_security_events_src_time ON security_events(src_ip, occurred_at);
CREATE INDEX IF NOT EXISTS idx_security_event_suspicious ON security_events(suspicious, occurred_at);
"""


def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class Database:
    def __init__(self, path):
        self.path = path
        self._lock = threading.RLock()
        with self.conn() as c:
            c.executescript(SCHEMA)
            columns = {row["name"] for row in c.execute("PRAGMA table_info(security_events)")}
            if "ml_score" not in columns:
                c.execute("ALTER TABLE security_events ADD COLUMN ml_score REAL")
            if "ml_suspicious" not in columns:
                c.execute("ALTER TABLE security_events ADD COLUMN ml_suspicious INTEGER NOT NULL DEFAULT 0")
            if "ml_reason" not in columns:
                c.execute("ALTER TABLE security_events ADD COLUMN ml_reason TEXT")

    @contextmanager
    def conn(self):
        con = sqlite3.connect(self.path, timeout=30)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        con.execute("PRAGMA journal_mode = WAL")
        try:
            with self._lock:
                yield con
                con.commit()
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    # ---------- helper umum ----------
    def query(self, sql, params=(), one=False):
        with self.conn() as c:
            cur = c.execute(sql, params)
            rows = cur.fetchall()
        if one:
            return rows[0] if rows else None
        return rows

    def execute(self, sql, params=()):
        with self.conn() as c:
            cur = c.execute(sql, params)
            return cur.lastrowid

    # ---------- settings ----------
    def get_setting(self, key, default=None):
        row = self.query("SELECT value FROM settings WHERE key=?", (key,), one=True)
        return json.loads(row["value"]) if row else default

    def set_setting(self, key, value):
        self.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value)),
        )

    def seed_settings(self, defaults):
        for k, v in defaults.items():
            if self.get_setting(k) is None:
                self.set_setting(k, v)

    # ---------- scans ----------
    def last_successful_scan(self, before_id=None):
        if before_id:
            return self.query(
                "SELECT * FROM scans WHERE status='success' AND id<? ORDER BY id DESC LIMIT 1",
                (before_id,), one=True)
        return self.query(
            "SELECT * FROM scans WHERE status='success' ORDER BY id DESC LIMIT 1", one=True)

    def scan_snapshot(self, scan_id):
        """Kembalikan dict {ip: {'host': row, 'ports': {(port, proto): row}}} untuk sebuah scan."""
        snap = {}
        for h in self.query("SELECT * FROM hosts WHERE scan_id=?", (scan_id,)):
            snap[h["ip"]] = {"host": dict(h), "ports": {}}
        for p in self.query("SELECT * FROM ports WHERE scan_id=? AND state='open'", (scan_id,)):
            snap.setdefault(p["ip"], {"host": {"ip": p["ip"]}, "ports": {}})
            snap[p["ip"]]["ports"][(p["port"], p["protocol"])] = dict(p)
        return snap

    def save_scan_results(self, scan_id, hosts):
        with self.conn() as c:
            for h in hosts:
                c.execute(
                    "INSERT INTO hosts(scan_id, ip, mac, vendor, hostname, os_guess, state) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (scan_id, h["ip"], h.get("mac"), h.get("vendor"), h.get("hostname"),
                     h.get("os_guess"), h.get("state", "up")))
                for p in h.get("ports", []):
                    c.execute(
                        "INSERT INTO ports(scan_id, ip, port, protocol, state, service, product, version) "
                        "VALUES(?,?,?,?,?,?,?,?)",
                        (scan_id, h["ip"], p["port"], p["protocol"], p["state"],
                         p.get("service"), p.get("product"), p.get("version")))

    def purge_old(self, days):
        self.execute(
            "DELETE FROM scans WHERE julianday('now') - julianday(started_at) > ?", (days,))

    # ---------- assets ----------
    def assets_map(self):
        return {r["ip"]: dict(r) for r in self.query("SELECT * FROM assets")}

    # ---------- pemeliharaan ----------
    TABLES = ("scans", "hosts", "ports", "anomalies", "security_events", "assets", "alert_log", "users")

    def stats(self):
        """Ringkasan isi database untuk halaman Pengaturan."""
        counts = {t: self.query(f"SELECT COUNT(*) n FROM {t}", one=True)["n"] for t in self.TABLES}
        span = self.query("SELECT MIN(started_at) first, MAX(started_at) last FROM scans", one=True)
        size = 0
        for suffix in ("", "-wal"):
            try:
                size += os.path.getsize(self.path + suffix)
            except OSError:
                pass
        return {"counts": counts, "first_scan": span["first"], "last_scan": span["last"],
                "size_bytes": size, "path": os.path.abspath(self.path)}

    def backup_to(self, dest_path):
        """Salinan database yang konsisten (aman walau aplikasi sedang menulis)."""
        with self._lock:
            src = sqlite3.connect(self.path, timeout=30)
            dst = sqlite3.connect(dest_path)
            try:
                src.backup(dst)
            finally:
                dst.close()
                src.close()
