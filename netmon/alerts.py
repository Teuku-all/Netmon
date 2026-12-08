"""Pengiriman notifikasi: Email (SMTP), Telegram, dan Webhook (Slack/Discord/Teams/custom).
Rahasia (password SMTP, token bot) dibaca dari environment variable, bukan dari database."""
import json
import logging
import os
import smtplib
import ssl
import urllib.request
from email.message import EmailMessage

from .db import now_iso

log = logging.getLogger("netmon.alerts")

SEV_ICON = {"info": "ℹ️", "low": "🟢", "medium": "🟡", "high": "🟠", "critical": "🔴"}


def format_message(anomalies, scan_id, base_url=""):
    lines = [f"⚠️ NetMon: {len(anomalies)} anomali terdeteksi (scan #{scan_id})", ""]
    for a in anomalies[:20]:
        lines.append(f"{SEV_ICON.get(a['severity'], '')} [{a['severity'].upper()}] {a['title']}")
        if a.get("detail"):
            lines.append(f"    {a['detail']}")
    if len(anomalies) > 20:
        lines.append(f"... dan {len(anomalies) - 20} lainnya.")
    if base_url:
        lines += ["", f"Detail: {base_url.rstrip('/')}/anomalies"]
    return "\n".join(lines)


def _post_json(url, payload, timeout=15):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if r.status >= 300:
            raise RuntimeError(f"HTTP {r.status}")


def send_email(cfg, subject, body):
    host = cfg.get("smtp_host")
    recipients = [x.strip() for x in (cfg.get("email_to") or "").split(",") if x.strip()]
    if not host or not recipients:
        raise RuntimeError("SMTP host / penerima email belum diatur.")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.get("email_from") or cfg.get("smtp_user") or "netmon@localhost"
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)
    port = int(cfg.get("smtp_port") or 587)
    user = cfg.get("smtp_user")
    password = os.environ.get("NETMON_SMTP_PASSWORD", "")
    if port == 465:
        with smtplib.SMTP_SSL(host, port, context=ssl.create_default_context(), timeout=20) as s:
            if user:
                s.login(user, password)
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=20) as s:
            s.starttls(context=ssl.create_default_context())
            if user:
                s.login(user, password)
            s.send_message(msg)


def send_telegram(cfg, text):
    token = os.environ.get("NETMON_TELEGRAM_TOKEN", "")
    chat_id = cfg.get("telegram_chat_id")
    if not token or not chat_id:
        raise RuntimeError("NETMON_TELEGRAM_TOKEN / chat_id belum diatur.")
    _post_json(f"https://api.telegram.org/bot{token}/sendMessage",
               {"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True})


def send_webhook(cfg, text, anomalies):
    url = cfg.get("webhook_url")
    if not url:
        raise RuntimeError("URL webhook belum diatur.")
    # 'text' dipakai Slack/Teams, 'content' dipakai Discord, 'anomalies' untuk sistem custom/SIEM.
    _post_json(url, {"text": text, "content": text[:1900], "anomalies": anomalies})


def dispatch(db, anomalies, scan_id, test=False):
    """Kirim notifikasi ke semua kanal yang aktif. Mengembalikan list (kanal, sukses, error)."""
    cfg = db.get_setting("alerts", {})
    threshold = cfg.get("min_severity", "high")
    from .anomaly import SEVERITY_ORDER
    if not test:
        anomalies = [a for a in anomalies
                     if SEVERITY_ORDER[a["severity"]] >= SEVERITY_ORDER.get(threshold, 3)]
    if not anomalies:
        return []

    text = format_message(anomalies, scan_id, cfg.get("base_url", ""))
    worst = max(anomalies, key=lambda a: SEVERITY_ORDER[a["severity"]])["severity"].upper()
    subject = f"[NetMon][{worst}] {len(anomalies)} anomali jaringan terdeteksi"

    results = []
    channels = [
        ("email", cfg.get("email_enabled"), lambda: send_email(cfg, subject, text)),
        ("telegram", cfg.get("telegram_enabled"), lambda: send_telegram(cfg, text)),
        ("webhook", cfg.get("webhook_enabled"), lambda: send_webhook(cfg, text, anomalies)),
    ]
    for name, enabled, fn in channels:
        if not enabled:
            continue
        try:
            fn()
            ok, err = True, None
        except Exception as e:  # noqa: BLE001 - kegagalan satu kanal tidak boleh menghentikan yang lain
            ok, err = False, str(e)[:500]
            log.warning("Gagal kirim alert via %s: %s", name, err)
        db.execute("INSERT INTO alert_log(sent_at, channel, success, message, error) VALUES(?,?,?,?,?)",
                   (now_iso(), name, int(ok), subject, err))
        results.append((name, ok, err))
    return results
