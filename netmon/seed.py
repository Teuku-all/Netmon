"""Isi database dengan riwayat scan contoh (mis. 24 jam terakhir), supaya semua
halaman bisa dicoba tanpa jaringan sungguhan.

Setiap scan melewati jalur yang sama dengan scan asli (parse XML -> simpan ->
deteksi anomali -> selesai otomatis), lalu waktunya dimundurkan ke masa lalu.
Notifikasi tidak dikirim selama pengisian.
"""
import random
from datetime import datetime, timedelta

from . import alerts
from .db import now_iso
from .mock import generate_xml
from .service import ScanService

# Keterangan inventaris untuk perangkat di data simulasi (lihat mock.BASE).
DEMO_ASSETS = {
    "192.168.10.1": ("Router gateway utama", "Tim jaringan", 1, "Rak server lantai 1"),
    "192.168.10.5": ("Server web", "Tim infrastruktur", 1, "Melayani situs internal"),
    "192.168.10.6": ("Server database", "Tim infrastruktur", 1, "PostgreSQL produksi"),
    "192.168.10.7": ("File server", "Tim infrastruktur", 0, "Berbagi berkas antarbagian"),
    "192.168.10.20": ("Printer lantai 2", "Bagian umum", 0, ""),
    "192.168.10.31": ("PC admin", "Tim TI", 0, "Akses remote desktop untuk helpdesk"),
    "192.168.10.32": ("PC keuangan", "Bagian keuangan", 0, ""),
    "192.168.10.40": ("CCTV lobi", "Keamanan gedung", 0, ""),
}

DATA_TABLES = ("anomalies", "scans", "assets", "alert_log")   # hosts/ports ikut terhapus (CASCADE)


class SeedError(Exception):
    pass


def seed_demo(db, hours=24, interval_minutes=30, reset=False, log=print):
    """Buat riwayat scan contoh. Mengembalikan jumlah scan yang dibuat."""
    has_data = db.query("SELECT 1 FROM scans LIMIT 1", one=True)
    if has_data and not reset:
        raise SeedError("Database sudah berisi data scan. Pakai --reset untuk menghapusnya "
                        "dan mengisi ulang dengan data demo.")
    if reset:
        for t in DATA_TABLES:
            db.execute(f"DELETE FROM {t}")

    db.set_setting("targets", "192.168.10.0/24")
    db.set_setting("interval_minutes", interval_minutes)

    svc = ScanService(db)
    step = timedelta(minutes=interval_minutes)
    n = max(2, int(hours * 60 / interval_minutes))
    start = datetime.now().astimezone() - step * (n - 1) - timedelta(minutes=4)
    rnd = random.Random(2026)
    fail_at = n // 3

    real_dispatch = alerts.dispatch
    alerts.dispatch = lambda *a, **kw: []          # jangan kirim notifikasi untuk data contoh
    try:
        for i in range(n):
            ts = start + step * i
            marker = now_iso()
            if i == fail_at:
                xml = "<nmaprun><host>"                # XML rusak -> contoh scan gagal
            else:
                xml = generate_xml(seed=i * 7 + 3, quiet=i < 2)
            scan_id = svc._run_scan("manual" if i in (5, n - 6) else "schedule", xml_text=xml)
            _backdate(db, scan_id, ts, marker, rnd)

            if i == 0:                                 # scan pertama yang bersih jadi baseline
                _make_baseline(db, scan_id, ts)
    finally:
        alerts.dispatch = real_dispatch

    _demo_handling(db)
    log(f"{n} scan contoh dibuat ({hours} jam terakhir, tiap {interval_minutes} menit).")
    return n


def _iso(dt):
    return dt.isoformat(timespec="seconds")


def _backdate(db, scan_id, ts, marker, rnd):
    """Pindahkan semua cap waktu yang baru ditulis ke waktu scan contoh."""
    dur = rnd.uniform(38, 170)
    db.execute("UPDATE scans SET started_at=?, finished_at=?, duration_sec=? WHERE id=?",
               (_iso(ts), _iso(ts + timedelta(seconds=dur)), dur, scan_id))
    stamp = _iso(ts + timedelta(seconds=dur))
    for col in ("first_seen", "last_seen", "handled_at"):
        db.execute(f"UPDATE anomalies SET {col}=? WHERE {col}>=?", (stamp, marker))


def _make_baseline(db, scan_id, ts):
    for ip, data in db.scan_snapshot(scan_id).items():
        label, owner, critical, notes = DEMO_ASSETS.get(ip, (data["host"].get("hostname") or "", "", 0, ""))
        db.execute(
            "INSERT OR REPLACE INTO assets(ip, mac, label, owner, critical, allowed_ports, notes, updated_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (ip, data["host"].get("mac"), label, owner, critical,
             ",".join(f"{p}/{proto}" for p, proto in sorted(data["ports"])), notes, _iso(ts)))


def _demo_handling(db):
    """Contoh alur penanganan: beberapa anomali lama ditandai ditangani/selesai oleh petugas."""
    rows = db.query("SELECT id, last_seen FROM anomalies WHERE status='open' ORDER BY id LIMIT 4")
    notes = [("acknowledged", "Sedang dicek tim jaringan di lokasi."),
             ("resolved", "Perangkat milik tamu, sudah diputus dari jaringan."),
             ("resolved", "Layanan sudah dimatikan dan port ditutup.")]
    for r, (status, note) in zip(rows, notes):
        handled = min(datetime.fromisoformat(r["last_seen"]) + timedelta(minutes=12),
                      datetime.now().astimezone())
        db.execute("UPDATE anomalies SET status=?, handled_by='admin', handled_at=?, note=? WHERE id=?",
                   (status, _iso(handled), note, r["id"]))

