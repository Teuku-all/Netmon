#!/usr/bin/env python3
"""Titik masuk NetMon.

  python run.py                     # jalankan web + penjadwal scan
  python run.py --scan-once         # jalankan satu scan lalu keluar (untuk uji / cron)
  python run.py --reset-password admin
  python run.py --seed-demo         # isi database dengan riwayat scan contoh 24 jam
"""
import argparse
import getpass
import os
import sys

from werkzeug.security import generate_password_hash


def main():
    ap = argparse.ArgumentParser(description="NetMon - pemantauan jaringan berbasis Nmap")
    ap.add_argument("--host", default=os.environ.get("NETMON_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("NETMON_PORT", 8080)))
    ap.add_argument("--config", default=os.environ.get("NETMON_CONFIG", "config.json"))
    ap.add_argument("--scan-once", action="store_true", help="jalankan satu scan lalu keluar")
    ap.add_argument("--reset-password", metavar="USERNAME", help="atur ulang password pengguna")
    ap.add_argument("--seed-demo", action="store_true",
                    help="isi database dengan riwayat scan contoh lalu keluar")
    ap.add_argument("--hours", type=int, default=24, help="rentang data contoh dalam jam (bawaan 24)")
    ap.add_argument("--reset", action="store_true",
                    help="bersama --seed-demo: hapus data scan, anomali, aset, dan log notifikasi lebih dulu")
    args = ap.parse_args()

    from netmon import create_app
    app = create_app(args.config, start_scheduler=not (args.scan_once or args.reset_password or args.seed_demo))
    db = app.extensions["netmon_db"]

    if args.reset_password:
        pw = getpass.getpass("Password baru: ")
        if len(pw) < 10:
            sys.exit("Password minimal 10 karakter.")
        from netmon.db import now_iso
        db.execute("INSERT INTO users(username, password_hash, created_at) VALUES(?,?,?) "
                   "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash",
                   (args.reset_password, generate_password_hash(pw), now_iso()))
        print(f"Password untuk '{args.reset_password}' diperbarui.")
        return

    if args.seed_demo:
        from netmon.seed import SeedError, seed_demo
        try:
            seed_demo(db, hours=max(1, args.hours), reset=args.reset)
        except SeedError as e:
            sys.exit(str(e))
        print(f"Database: {db.path}")
        return

    if args.scan_once:
        scan_id = app.extensions["netmon_service"].run_scan("manual")
        row = db.query("SELECT * FROM scans WHERE id=?", (scan_id,), one=True)
        print(f"Scan #{scan_id}: {row['status']} - {row['host_count']} host, "
              f"{row['open_port_count']} port terbuka, {row['anomaly_count']} anomali")
        return

    # Server bawaan Flask cukup untuk jaringan internal. use_reloader=False wajib
    # agar penjadwal tidak berjalan dua kali.
    app.run(host=args.host, port=args.port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
