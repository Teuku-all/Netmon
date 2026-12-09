"""Lightweight unsupervised behavior model for security event metadata.

The model learns a robust baseline from historical one-minute event windows for
each source IP. It uses median/MAD distances so a few unusual windows do not
immediately redefine normal behavior. Scores are advisory and never block traffic.
"""
from datetime import datetime, timedelta
import math
import statistics
import threading

MODEL_VERSION = "robust-window-v1"
LOOKBACK_DAYS = 30
MIN_WINDOWS = 10
ALERT_SCORE = 70
FEATURES = (
    ("events", "jumlah event"),
    ("ports", "variasi port tujuan"),
    ("targets", "jumlah perangkat tujuan"),
    ("failed", "login gagal"),
    ("ids", "alert/drop IDS"),
)

_lock = threading.Lock()
_baseline_cache = {}


def _as_iso(value):
    return value.isoformat(timespec="seconds")


def _event_features(db, row):
    try:
        when = datetime.fromisoformat(row["occurred_at"])
    except (TypeError, ValueError):
        return None
    one_minute = _as_iso(when - timedelta(seconds=60))
    source = row["src_ip"]
    recent = db.query(
        "SELECT COUNT(*) AS events, "
        "COUNT(DISTINCT CASE WHEN dest_port IS NOT NULL "
        "THEN COALESCE(dest_ip,'') || ':' || dest_port END) AS ports, "
        "COUNT(DISTINCT dest_ip) AS targets, "
        "SUM(CASE WHEN event_type IN ('login_failed','login_throttled') THEN 1 ELSE 0 END) AS failed, "
        "SUM(CASE WHEN event_type IN ('alert','drop') THEN 1 ELSE 0 END) AS ids "
        "FROM security_events WHERE src_ip=? AND julianday(occurred_at)>=julianday(?) "
        "AND julianday(occurred_at)<=julianday(?)",
        (source, one_minute, row["occurred_at"]), one=True,
    )
    return {
        "events": recent["events"] or 0,
        "ports": recent["ports"] or 0,
        "targets": recent["targets"] or 0,
        "failed": recent["failed"] or 0,
        "ids": recent["ids"] or 0,
    }


def _baseline_rows(db, source, when):
    start = _as_iso(when - timedelta(days=LOOKBACK_DAYS))
    before = _as_iso(when - timedelta(seconds=60))
    rows = db.query(
        "SELECT strftime('%Y-%m-%dT%H:%M', occurred_at) AS bucket, "
        "COUNT(*) AS events, "
        "COUNT(DISTINCT CASE WHEN dest_port IS NOT NULL "
        "THEN COALESCE(dest_ip,'') || ':' || dest_port END) AS ports, "
        "COUNT(DISTINCT dest_ip) AS targets, "
        "SUM(CASE WHEN event_type IN ('login_failed','login_throttled') THEN 1 ELSE 0 END) AS failed, "
        "SUM(CASE WHEN event_type IN ('alert','drop') THEN 1 ELSE 0 END) AS ids "
        "FROM security_events WHERE src_ip=? AND julianday(occurred_at)>=julianday(?) "
        "AND julianday(occurred_at)<julianday(?) GROUP BY bucket "
        "ORDER BY bucket DESC LIMIT 1000",
        (source, start, before),
    )
    if len(rows) >= MIN_WINDOWS:
        return rows, "IP sumber"

    # New or quiet sources borrow a network-wide baseline until they have enough history.
    rows = db.query(
        "SELECT strftime('%Y-%m-%dT%H:%M', occurred_at) || ':' || COALESCE(src_ip,'') AS bucket, "
        "COUNT(*) AS events, "
        "COUNT(DISTINCT CASE WHEN dest_port IS NOT NULL "
        "THEN COALESCE(dest_ip,'') || ':' || dest_port END) AS ports, "
        "COUNT(DISTINCT dest_ip) AS targets, "
        "SUM(CASE WHEN event_type IN ('login_failed','login_throttled') THEN 1 ELSE 0 END) AS failed, "
        "SUM(CASE WHEN event_type IN ('alert','drop') THEN 1 ELSE 0 END) AS ids "
        "FROM security_events WHERE julianday(occurred_at)>=julianday(?) "
        "AND julianday(occurred_at)<julianday(?) AND src_ip IS NOT NULL "
        "GROUP BY bucket ORDER BY bucket DESC LIMIT 2000",
        (start, before),
    )
    return rows, "jaringan"


def _get_baseline(db, source, when):
    minute_key = when.strftime("%Y-%m-%dT%H:%M")
    cache_key = (source, minute_key)
    with _lock:
        cached = _baseline_cache.get(cache_key)
    if cached:
        return cached
    rows, scope = _baseline_rows(db, source, when)
    if len(rows) < MIN_WINDOWS:
        return None
    values = {key: [float(r[key] or 0) for r in rows] for key, _ in FEATURES}
    result = (values, scope, len(rows))
    with _lock:
        _baseline_cache[cache_key] = result
        # Bound memory as the app runs for a long time.
        if len(_baseline_cache) > 256:
            _baseline_cache.clear()
            _baseline_cache[cache_key] = result
    return result


def score_event(db, event_id):
    """Score one stored event using past behavior; return score metadata or None."""
    row = db.query(
        "SELECT id, occurred_at, src_ip, event_type FROM security_events WHERE id=?",
        (event_id,), one=True,
    )
    if not row or not row["src_ip"]:
        return None
    try:
        when = datetime.fromisoformat(row["occurred_at"])
    except (TypeError, ValueError):
        return None
    baseline = _get_baseline(db, row["src_ip"], when)
    if not baseline:
        return None
    learned, scope, sample_count = baseline
    observed = _event_features(db, row)
    if observed is None:
        return None

    deviations = []
    for key, label in FEATURES:
        samples = learned[key]
        center = statistics.median(samples)
        mad = statistics.median(abs(value - center) for value in samples)
        # Poisson-like floor avoids extreme scores when a feature is usually zero.
        scale = max(1.4826 * mad, math.sqrt(max(center, 1.0)), 1.0)
        z = max(0.0, (observed[key] - center) / scale)
        deviations.append((z, key, label, center, observed[key]))

    deviations.sort(reverse=True)
    top = deviations[:2]
    score = min(100, int(round(top[0][0] * 18)))
    suspicious = score >= ALERT_SCORE
    reason = "; ".join(
        f"{label}: {int(value)} vs pola {center:.1f}"
        for z, _key, label, center, value in top if z >= 1.5
    ) or f"Pola masih dalam rentang data pembanding ({scope}, {sample_count} jendela)."
    db.execute(
        "UPDATE security_events SET ml_score=?, ml_suspicious=?, ml_reason=? WHERE id=?",
        (score, int(suspicious), reason, event_id),
    )
    return {"score": score, "suspicious": suspicious, "reason": reason,
            "scope": scope, "samples": sample_count, "version": MODEL_VERSION}
