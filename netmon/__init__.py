"""NetMon — pemantauan jaringan berkala berbasis Nmap."""
import json
import logging
import os
import secrets

from flask import Flask
from werkzeug.security import generate_password_hash

from .db import Database, now_iso
from .service import ScanService

DEFAULT_SETTINGS = {
    "targets": "192.168.1.0/24",
    "nmap_args": "-sV -T4 --top-ports 1000 --host-timeout 5m",
    "interval_minutes": 30,
    "scheduler_enabled": True,
    "scan_timeout_sec": 1500,
    "retention_days": 90,
    "host_spike_pct": 30,
    "keep_raw_xml": True,
    "suricata_eve_path": "",
    "security_event_retention_days": 30,
    "alerts": {
        "min_severity": "high",
        "base_url": "",
        "email_enabled": False, "smtp_host": "", "smtp_port": 587, "smtp_user": "",
        "email_from": "", "email_to": "",
        "telegram_enabled": False, "telegram_chat_id": "",
        "webhook_enabled": False, "webhook_url": "",
    },
}


def _load_config(path):
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return {}


def _ensure_admin(db, log):
    if db.query("SELECT 1 FROM users LIMIT 1", one=True):
        return
    password = os.environ.get("NETMON_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
    db.execute("INSERT INTO users(username, password_hash, created_at) VALUES(?,?,?)",
               ("admin", generate_password_hash(password), now_iso()))
    if not os.environ.get("NETMON_ADMIN_PASSWORD"):
        log.warning("=" * 60)
        log.warning("Akun admin dibuat. Username: admin  Password: %s", password)
        log.warning("Simpan password ini lalu ganti lewat menu Pengaturan.")
        log.warning("=" * 60)


def create_app(config_path=None, start_scheduler=True):
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    log = logging.getLogger("netmon")

    cfg = _load_config(config_path or os.environ.get("NETMON_CONFIG", "config.json"))
    data_dir = cfg.get("data_dir") or os.environ.get("NETMON_DATA_DIR", "data")
    os.makedirs(data_dir, exist_ok=True)

    db = Database(os.path.join(data_dir, "netmon.db"))
    defaults = {**DEFAULT_SETTINGS, **{k: v for k, v in cfg.get("settings", {}).items()}}
    db.seed_settings(defaults)
    _ensure_admin(db, log)

    app = Flask(__name__)
    secret_file = os.path.join(data_dir, ".secret_key")
    if not os.path.exists(secret_file):
        with open(secret_file, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(secret_file, 0o600)
    with open(secret_file) as f:
        app.secret_key = f.read().strip()
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=bool(cfg.get("https", False)))

    service = ScanService(db)
    app.extensions["netmon_db"] = db
    app.extensions["netmon_service"] = service

    from .views import bp
    app.register_blueprint(bp)

    if service.mock:
        log.warning("MODE SIMULASI AKTIF (NETMON_MOCK=1): data scan adalah data contoh.")
    if start_scheduler:
        service.start()
    else:
        service.start_event_monitor()
    return app
