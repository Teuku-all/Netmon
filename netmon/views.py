import csv
import io
import os
import secrets
import tempfile
import time
from datetime import datetime
from functools import wraps

from flask import (Blueprint, Response, abort, current_app, flash, jsonify, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import alerts, scanner
from .anomaly import SEVERITY_ORDER, parse_allowed
from .db import now_iso
from .event_monitor import record_web_event

bp = Blueprint("main", __name__)


def db():
    return current_app.extensions["netmon_db"]


def svc():
    return current_app.extensions["netmon_service"]


# ---------------------------------------------------------------- keamanan
def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("user"):
            return redirect(url_for("main.login", next=request.path))
        return fn(*a, **kw)
    return wrapper


@bp.before_app_request
def csrf_protect():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    if request.method == "POST":
        token = request.form.get("csrf") or request.headers.get("X-CSRF-Token")
        if not token or not secrets.compare_digest(token, session["csrf"]):
            abort(400, "Token CSRF tidak valid. Muat ulang halaman.")


@bp.app_context_processor
def inject_globals():
    open_count = 0
    if session.get("user"):
        row = db().query("SELECT COUNT(*) n FROM anomalies WHERE status='open'", one=True)
        open_count = row["n"]
    return {"csrf_token": session.get("csrf", ""), "open_anomalies": open_count,
            "mock_mode": svc().mock, "current_user": session.get("user")}


@bp.app_template_filter("dt")
def fmt_dt(value):
    if not value:
        return "-"
    try:
        return datetime.fromisoformat(value).strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return value


@bp.app_template_filter("filesize")
def fmt_filesize(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


@bp.app_template_filter("ago")
def fmt_ago(value):
    """Waktu relatif singkat dalam bahasa Indonesia, mis. '5 menit lalu'."""
    if not value:
        return "-"
    try:
        then = datetime.fromisoformat(value)
    except ValueError:
        return value
    now = datetime.now(then.tzinfo) if then.tzinfo else datetime.now()
    s = int((now - then).total_seconds())
    if s < 60:
        return "baru saja"
    for unit, size in (("hari", 86400), ("jam", 3600), ("menit", 60)):
        if s >= size:
            return f"{s // size} {unit} lalu"
    return "baru saja"


_failed = {}


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.remote_addr
        attempts = [t for t in _failed.get(ip, []) if t > time.time() - 600]
        if len(attempts) >= 5:
            record_web_event(db(), "login_throttled", ip, request.environ.get("SERVER_PORT"),
                             suspicious=True, reason="Batas percobaan login tercapai.")
            flash("Terlalu banyak percobaan gagal. Coba lagi dalam 10 menit.", "error")
            return render_template("login.html"), 429
        u = request.form.get("username", "").strip()
        row = db().query("SELECT * FROM users WHERE username=?", (u,), one=True)
        if row and check_password_hash(row["password_hash"], request.form.get("password", "")):
            record_web_event(db(), "login_success", ip, request.environ.get("SERVER_PORT"))
            session.clear()
            session["user"] = u
            session["csrf"] = secrets.token_urlsafe(32)
            _failed.pop(ip, None)
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("main.dashboard"))
        _failed[ip] = attempts + [time.time()]
        prior_failures = db().query(
            "SELECT COUNT(*) AS n FROM security_events WHERE source='web' "
            "AND event_type='login_failed' AND src_ip=? "
            "AND julianday('now') - julianday(occurred_at) <= 10.0/1440",
            (ip,), one=True,
        )["n"]
        repeated = prior_failures + 1 >= 5
        record_web_event(
            db(), "login_failed", ip, request.environ.get("SERVER_PORT"),
            suspicious=repeated,
            reason="Lima atau lebih percobaan login gagal dari IP ini dalam 10 menit." if repeated else None,
        )
        flash("Username atau password salah.", "error")
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("main.login"))


# ---------------------------------------------------------------- dashboard
@bp.route("/")
@login_required
def dashboard():
    d = db()
    last = d.query("SELECT * FROM scans ORDER BY id DESC LIMIT 1", one=True)
    last_ok = d.last_successful_scan()
    recent = d.query("SELECT * FROM scans ORDER BY id DESC LIMIT 48")
    trend = list(reversed([r for r in recent if r["status"] == "success"]))
    sev_counts = {s: 0 for s in SEVERITY_ORDER}
    for r in d.query("SELECT severity, COUNT(*) n FROM anomalies WHERE status='open' GROUP BY severity"):
        sev_counts[r["severity"]] = r["n"]
    latest_anoms = d.query(
        "SELECT * FROM anomalies WHERE status='open' ORDER BY "
        "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
        "WHEN 'low' THEN 3 ELSE 4 END, id DESC LIMIT 8")
    next_in = None
    if svc().next_run_at:
        next_in = max(0, int(svc().next_run_at - time.time()))
    alert_cfg = d.get_setting("alerts", {}) or {}
    setup = {
        "targets": bool(d.get_setting("targets", "")),
        "first_scan": last_ok is not None,
        "baseline": d.query("SELECT COUNT(*) n FROM assets", one=True)["n"] > 0,
        "alerts": any(alert_cfg.get(k) for k in ("email_enabled", "telegram_enabled", "webhook_enabled")),
    }
    return render_template("dashboard.html", last=last, last_ok=last_ok, recent=recent[:10], setup=setup,
                           trend=trend, sev_counts=sev_counts, latest_anoms=latest_anoms,
                           running=svc().running, next_in=next_in,
                           interval=d.get_setting("interval_minutes", 30),
                           targets=d.get_setting("targets", ""))


@bp.route("/api/status")
@login_required
def api_status():
    last = db().query("SELECT id, status, started_at, finished_at FROM scans ORDER BY id DESC LIMIT 1", one=True)
    return jsonify(running=svc().running,
                   next_in=max(0, int(svc().next_run_at - time.time())) if svc().next_run_at else None,
                   last_scan=dict(last) if last else None)


@bp.route("/scan/now", methods=["POST"])
@login_required
def scan_now():
    if svc().trigger_now():
        flash("Scan dimulai. Untuk jaringan /24, proses biasanya memerlukan beberapa menit; hasil akan muncul otomatis.", "ok")
    else:
        flash("Scan sedang berjalan. Tunggu hasilnya sebelum memulai scan baru.", "warn")
    return redirect(request.referrer or url_for("main.dashboard"))


# ---------------------------------------------------------------- scans
@bp.route("/scans")
@login_required
def scans():
    page = max(1, request.args.get("page", 1, type=int))
    rows = db().query("SELECT id, started_at, finished_at, status, trigger, host_count, "
                      "open_port_count, anomaly_count, duration_sec, error FROM scans "
                      "ORDER BY id DESC LIMIT 50 OFFSET ?", ((page - 1) * 50,))
    return render_template("scans.html", rows=rows, page=page)


@bp.route("/scans/<int:scan_id>")
@login_required
def scan_detail(scan_id):
    d = db()
    scan = d.query("SELECT * FROM scans WHERE id=?", (scan_id,), one=True) or abort(404)
    hosts = d.query("SELECT * FROM hosts WHERE scan_id=? ORDER BY ip", (scan_id,))
    ports = {}
    for p in d.query("SELECT * FROM ports WHERE scan_id=? ORDER BY port", (scan_id,)):
        ports.setdefault(p["ip"], []).append(p)
    hosts = sorted(hosts, key=lambda h: tuple(int(x) if x.isdigit() else 0 for x in h["ip"].split(".")))
    anoms = d.query("SELECT * FROM anomalies WHERE scan_id=? ORDER BY id", (scan_id,))
    return render_template("scan_detail.html", scan=scan, hosts=hosts, ports=ports,
                           anoms=anoms, assets=d.assets_map())


@bp.route("/scans/<int:scan_id>/xml")
@login_required
def scan_xml(scan_id):
    row = db().query("SELECT raw_xml FROM scans WHERE id=?", (scan_id,), one=True)
    if not row or not row["raw_xml"]:
        abort(404)
    return Response(row["raw_xml"], mimetype="application/xml",
                    headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.xml"})


# ---------------------------------------------------------------- anomali
def _anomaly_filter():
    status = request.args.get("status", "open")
    sev = request.args.get("severity", "")
    q = request.args.get("q", "").strip()
    sql, params = "SELECT * FROM anomalies WHERE 1=1", []
    if status != "all":
        sql += " AND status=?"
        params.append(status)
    if sev in SEVERITY_ORDER:
        sql += " AND severity=?"
        params.append(sev)
    if q:
        sql += " AND (ip LIKE ? OR title LIKE ? OR type LIKE ?)"
        params += [f"%{q}%"] * 3
    sql += (" ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, "
            "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
            "WHEN 'low' THEN 3 ELSE 4 END, last_seen DESC LIMIT 500")
    return sql, params, status, sev, q


@bp.route("/anomalies")
@login_required
def anomalies():
    sql, params, status, sev, q = _anomaly_filter()
    return render_template("anomalies.html", rows=db().query(sql, params),
                           status=status, sev=sev, q=q, severities=list(SEVERITY_ORDER))


@bp.route("/events")
@login_required
def security_events():
    event_filter = request.args.get("view", "suspicious")
    q = request.args.get("q", "").strip()
    sql = "SELECT * FROM security_events WHERE 1=1"
    params = []
    if event_filter == "suspicious":
        sql += " AND suspicious=1"
    elif event_filter == "ml":
        sql += " AND ml_suspicious=1"
    elif event_filter in ("suricata", "web"):
        sql += " AND source=?"
        params.append(event_filter)
    if q:
        sql += " AND (src_ip LIKE ? OR dest_ip LIKE ? OR signature LIKE ? OR reason LIKE ? OR ml_reason LIKE ?)"
        params.extend([f"%{q}%"] * 5)
    sql += " ORDER BY occurred_at DESC, id DESC LIMIT 300"
    rows = db().query(sql, params)
    path = (db().get_setting("suricata_eve_path", "") or "").strip()
    eve_readable = bool(path and os.path.isfile(path) and os.access(path, os.R_OK))
    stats = db().query(
        "SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN suspicious=1 THEN 1 ELSE 0 END),0) AS suspicious, "
        "COALESCE(SUM(CASE WHEN ml_suspicious=1 THEN 1 ELSE 0 END),0) AS ml_suspicious, "
        "COALESCE(SUM(CASE WHEN ml_score IS NOT NULL THEN 1 ELSE 0 END),0) AS ml_scored, "
        "COALESCE(SUM(CASE WHEN source='suricata' THEN 1 ELSE 0 END),0) AS suricata "
        "FROM security_events WHERE occurred_at >= ?",
        ((datetime.now().astimezone().replace(hour=0, minute=0, second=0, microsecond=0)).isoformat(),),
        one=True,
    )
    return render_template("events.html", rows=rows, event_filter=event_filter, q=q,
                           eve_path=path, eve_readable=eve_readable, stats=stats)


@bp.route("/anomalies/export.csv")
@login_required
def anomalies_csv():
    sql, params, *_ = _anomaly_filter()
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ["id", "first_seen", "last_seen", "occurrences", "severity", "type", "ip", "port",
            "title", "detail", "status", "handled_by", "handled_at", "note"]
    w.writerow(cols)
    for r in db().query(sql, params):
        w.writerow([r[c] for c in cols])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=anomali-netmon.csv"})


@bp.route("/anomalies/update", methods=["POST"])
@login_required
def anomalies_update():
    ids = [int(i) for i in request.form.getlist("ids") if i.isdigit()]
    action = request.form.get("action")
    note = request.form.get("note", "").strip()
    status = {"ack": "acknowledged", "resolve": "resolved", "reopen": "open"}.get(action)
    if not ids or not status:
        flash("Pilih minimal satu anomali dan satu tindakan.", "warn")
    else:
        for i in ids:
            db().execute(
                "UPDATE anomalies SET status=?, handled_by=?, handled_at=?, "
                "note=CASE WHEN ?='' THEN note ELSE ? END WHERE id=?",
                (status, session["user"], now_iso(), note, note, i))
        flash(f"{len(ids)} anomali diperbarui menjadi '{status}'.", "ok")
    return redirect(request.referrer or url_for("main.anomalies"))


# ---------------------------------------------------------------- host & aset
@bp.route("/hosts")
@login_required
def hosts():
    d = db()
    last = d.last_successful_scan()
    snap = d.scan_snapshot(last["id"]) if last else {}
    assets = d.assets_map()
    rows = []
    for ip, data in snap.items():
        rows.append({"ip": ip, **{k: data["host"].get(k) for k in ("mac", "vendor", "hostname", "os_guess")},
                     "ports": sorted(data["ports"].values(), key=lambda p: p["port"]),
                     "asset": assets.get(ip)})
    rows.sort(key=lambda r: tuple(int(x) if x.isdigit() else 0 for x in r["ip"].split(".")))
    missing = [a for ip, a in assets.items() if ip not in snap]
    return render_template("hosts.html", rows=rows, last=last, missing=missing)


@bp.route("/assets", methods=["GET", "POST"])
@login_required
def assets():
    d = db()
    if request.method == "POST":
        ip = request.form.get("ip", "").strip()
        try:
            scanner.validate_targets(ip)
        except scanner.ScanError as e:
            flash(str(e), "error")
            return redirect(url_for("main.assets"))
        allowed = request.form.get("allowed_ports", "").strip()
        allowed = ",".join(f"{p}/{proto}" for p, proto in sorted(parse_allowed(allowed)))
        d.execute(
            "INSERT INTO assets(ip, mac, label, owner, critical, allowed_ports, notes, updated_at) "
            "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET mac=excluded.mac, label=excluded.label, "
            "owner=excluded.owner, critical=excluded.critical, allowed_ports=excluded.allowed_ports, "
            "notes=excluded.notes, updated_at=excluded.updated_at",
            (ip, request.form.get("mac", "").strip().upper() or None, request.form.get("label", "").strip(),
             request.form.get("owner", "").strip(), 1 if request.form.get("critical") else 0,
             allowed, request.form.get("notes", "").strip(), now_iso()))
        flash(f"Aset {ip} disimpan.", "ok")
        return redirect(url_for("main.assets"))
    edit = None
    if request.args.get("ip"):
        edit = d.query("SELECT * FROM assets WHERE ip=?", (request.args["ip"],), one=True)
        if not edit:
            # Prefill dari hasil scan terakhir (tombol "Daftarkan" di halaman Host)
            last = d.last_successful_scan()
            snap = d.scan_snapshot(last["id"]) if last else {}
            h = snap.get(request.args["ip"])
            if h:
                edit = {"ip": request.args["ip"], "mac": h["host"].get("mac"),
                        "label": h["host"].get("hostname") or "", "owner": "", "critical": 0,
                        "allowed_ports": ",".join(f"{p}/{proto}" for p, proto in sorted(h["ports"])),
                        "notes": ""}
    rows = d.query("SELECT * FROM assets ORDER BY ip")
    return render_template("assets.html", rows=rows, edit=edit)


@bp.route("/assets/import-last", methods=["POST"])
@login_required
def assets_import_last():
    """Jadikan semua host pada scan terakhir sebagai baseline aset (port yang terbuka = diizinkan)."""
    d = db()
    last = d.last_successful_scan()
    if not last:
        flash("Belum ada scan yang berhasil.", "warn")
        return redirect(url_for("main.assets"))
    n = 0
    for ip, data in d.scan_snapshot(last["id"]).items():
        if d.query("SELECT 1 FROM assets WHERE ip=?", (ip,), one=True):
            continue
        d.execute("INSERT INTO assets(ip, mac, label, allowed_ports, updated_at) VALUES(?,?,?,?,?)",
                  (ip, data["host"].get("mac"), data["host"].get("hostname") or "",
                   ",".join(f"{p}/{proto}" for p, proto in sorted(data["ports"])), now_iso()))
        n += 1
    flash(f"{n} host dari scan #{last['id']} dijadikan baseline aset. Tinjau dan sesuaikan port yang diizinkan.", "ok")
    return redirect(url_for("main.assets"))


@bp.route("/assets/delete", methods=["POST"])
@login_required
def assets_delete():
    db().execute("DELETE FROM assets WHERE ip=?", (request.form.get("ip", ""),))
    flash("Aset dihapus.", "ok")
    return redirect(url_for("main.assets"))


# ---------------------------------------------------------------- pengaturan
@bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    d = db()
    if request.method == "POST":
        section = request.form.get("section")
        if section == "scan":
            targets = request.form.get("targets", "").strip()
            args = request.form.get("nmap_args", "").strip()
            try:
                scanner.validate_targets(targets)
                scanner.validate_args(args)
                interval = int(request.form.get("interval_minutes", 30))
                if not 5 <= interval <= 1440:
                    raise ValueError("Interval harus 5–1440 menit.")
                retention = int(request.form.get("retention_days", 90))
            except (scanner.ScanError, ValueError) as e:
                flash(str(e), "error")
                return redirect(url_for("main.settings"))
            d.set_setting("targets", targets)
            d.set_setting("nmap_args", args)
            d.set_setting("interval_minutes", interval)
            d.set_setting("retention_days", max(1, retention))
            d.set_setting("scheduler_enabled", bool(request.form.get("scheduler_enabled")))
            svc().reschedule()
            flash("Pengaturan scan disimpan.", "ok")
        elif section == "alerts":
            cfg = d.get_setting("alerts", {})
            for k in ("min_severity", "base_url", "smtp_host", "smtp_user", "email_from",
                      "email_to", "telegram_chat_id", "webhook_url"):
                cfg[k] = request.form.get(k, "").strip()
            if cfg["min_severity"] not in SEVERITY_ORDER:
                cfg["min_severity"] = "high"
            cfg["smtp_port"] = request.form.get("smtp_port", 587, type=int)
            for k in ("email_enabled", "telegram_enabled", "webhook_enabled"):
                cfg[k] = bool(request.form.get(k))
            d.set_setting("alerts", cfg)
            flash("Pengaturan notifikasi disimpan.", "ok")
        elif section == "security_monitor":
            eve_path = os.path.expanduser(request.form.get("suricata_eve_path", "").strip())
            try:
                retention = int(request.form.get("security_event_retention_days", 30))
                if eve_path and not os.path.isabs(eve_path):
                    raise ValueError("Path log Suricata harus berupa path absolut.")
                if "\x00" in eve_path:
                    raise ValueError("Path log tidak valid.")
                if not 1 <= retention <= 365:
                    raise ValueError("Retensi event harus antara 1–365 hari.")
            except ValueError as e:
                flash(str(e), "error")
                return redirect(url_for("main.settings"))
            d.set_setting("suricata_eve_path", eve_path)
            d.set_setting("security_event_retention_days", retention)
            flash("Pemantauan event disimpan. Log baru akan dibaca otomatis jika file bisa diakses.", "ok")
        elif section == "test_alert":
            sample = [{"type": "TEST", "severity": "high", "ip": None, "port": None,
                       "title": "Uji coba notifikasi NetMon", "detail": "Jika pesan ini diterima, kanal notifikasi berfungsi."}]
            res = alerts.dispatch(d, sample, 0, test=True)
            if not res:
                flash("Tidak ada kanal notifikasi yang aktif.", "warn")
            for name, ok, err in res:
                flash(f"{name}: {'berhasil' if ok else 'gagal – ' + err}", "ok" if ok else "error")
        elif section == "password":
            row = d.query("SELECT * FROM users WHERE username=?", (session["user"],), one=True)
            new = request.form.get("new_password", "")
            if not check_password_hash(row["password_hash"], request.form.get("old_password", "")):
                flash("Password lama salah.", "error")
            elif len(new) < 10:
                flash("Password baru minimal 10 karakter.", "error")
            else:
                d.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), row["id"]))
                flash("Password berhasil diganti.", "ok")
        return redirect(url_for("main.settings"))

    alert_log = d.query("SELECT * FROM alert_log ORDER BY id DESC LIMIT 15")
    return render_template("settings.html", s={k: d.get_setting(k) for k in (
        "targets", "nmap_args", "interval_minutes", "retention_days", "scheduler_enabled",
        "suricata_eve_path", "security_event_retention_days")},
        a=d.get_setting("alerts", {}), alert_log=alert_log, severities=list(SEVERITY_ORDER),
        dbinfo=d.stats())


@bp.route("/settings/backup", methods=["POST"])
@login_required
def db_backup():
    """Unduh salinan lengkap database SQLite (berisi hash password: simpan di tempat aman)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "netmon.db")
        db().backup_to(path)
        with open(path, "rb") as f:
            data = f.read()
    name = f"netmon-backup-{datetime.now().strftime('%Y%m%d-%H%M')}.db"
    return Response(data, mimetype="application/vnd.sqlite3",
                    headers={"Content-Disposition": f"attachment; filename={name}",
                             "Cache-Control": "no-store"})
