"""Mesin deteksi anomali: membandingkan scan terbaru dengan scan sebelumnya
dan dengan inventaris aset (baseline) yang disetujui."""

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Port yang sering disalahgunakan / tidak seharusnya terbuka di jaringan internal.
RISKY_PORTS = {
    21: "FTP (tanpa enkripsi)", 23: "Telnet (tanpa enkripsi)", 69: "TFTP",
    135: "MS RPC", 139: "NetBIOS", 445: "SMB", 1433: "MS SQL Server",
    1521: "Oracle DB", 2375: "Docker API tanpa TLS", 3306: "MySQL",
    3389: "Remote Desktop (RDP)", 5432: "PostgreSQL", 5900: "VNC",
    5985: "WinRM", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached",
    27017: "MongoDB",
}
# Port yang lazim dipakai backdoor / malware.
SUSPICIOUS_PORTS = {
    1337: "port backdoor umum", 4444: "Metasploit default", 5555: "ADB / backdoor",
    6666: "IRC/botnet", 6667: "IRC/botnet", 12345: "NetBus", 31337: "Back Orifice",
}

# Sinyal berbeda yang bisa digabung untuk menyimpulkan bahwa satu host perlu
# ditinjau sebagai anomali. Satu sinyal saja tetap dicatat sebagai temuan biasa.
HOST_INDICATORS = {
    "UNKNOWN_DEVICE", "SUSPICIOUS_PORT", "POLICY_VIOLATION", "MAC_MISMATCH",
    "MAC_CHANGE", "NEW_PORT", "SERVICE_CHANGE",
}


def _bump(sev, steps=1):
    names = list(SEVERITY_ORDER)
    return names[min(SEVERITY_ORDER[sev] + steps, len(names) - 1)]


def _port_label(key):
    port, proto = key
    return f"{port}/{proto}"


def _svc_str(p):
    return " ".join(x for x in (p.get("service"), p.get("product"), p.get("version")) if x) or "-"


def parse_allowed(allowed):
    """'22/tcp, 80, 443/tcp' -> {(22,'tcp'), (80,'tcp'), (443,'tcp')}"""
    result = set()
    for item in (allowed or "").replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        port, _, proto = item.partition("/")
        if port.isdigit():
            result.add((int(port), (proto or "tcp").lower()))
    return result


def _add_correlated_host_findings(found):
    """Tandai host bila minimal dua jenis pemeriksaan independen memberi sinyal."""
    by_ip = {}
    for item in found:
        if item["ip"] and item["type"] in HOST_INDICATORS:
            by_ip.setdefault(item["ip"], []).append(item)

    for ip, indicators in by_ip.items():
        kinds = {item["type"] for item in indicators}
        if len(kinds) < 2:
            continue
        names = ", ".join(sorted(kinds))
        evidence = " ".join(item["title"] + "." for item in indicators)
        sev = "critical" if "SUSPICIOUS_PORT" in kinds else "high"
        found.append({
            "type": "HOST_ANOMALY", "severity": sev,
            "title": f"Host menunjukkan beberapa indikator anomali: {ip}",
            "detail": f"{len(kinds)} jenis pemeriksaan memberi sinyal ({names}). {evidence}",
            "ip": ip, "port": None,
        })


def detect(current, previous, assets, history_host_counts=None, spike_pct=30):
    """
    current / previous : snapshot {ip: {'host': {...}, 'ports': {(port, proto): {...}}}}
    previous boleh None (scan pertama).
    assets  : {ip: row dari tabel assets}
    history_host_counts : list jumlah host dari beberapa scan terakhir
    Mengembalikan list dict anomali: type, severity, ip, port, title, detail.
    """
    found = []

    def add(type_, sev, title, detail="", ip=None, port=None):
        found.append({"type": type_, "severity": sev, "title": title,
                      "detail": detail, "ip": ip, "port": port})

    # ---- 1. Perangkat tak dikenal & port berbahaya (berlaku juga di scan pertama) ----
    for ip, data in current.items():
        asset = assets.get(ip)
        h = data["host"]
        if assets and not asset:
            add("UNKNOWN_DEVICE", "high", f"Perangkat tidak terdaftar: {ip}",
                f"MAC {h.get('mac') or '-'} ({h.get('vendor') or 'vendor tidak diketahui'}), "
                f"hostname {h.get('hostname') or '-'}. Perangkat ini tidak ada di inventaris aset.",
                ip=ip)

        allowed = parse_allowed(asset.get("allowed_ports")) if asset else set()
        for key, p in data["ports"].items():
            port = key[0]
            if port in SUSPICIOUS_PORTS:
                add("SUSPICIOUS_PORT", "critical",
                    f"Port mencurigakan {_port_label(key)} terbuka di {ip}",
                    f"{SUSPICIOUS_PORTS[port]}. Layanan: {_svc_str(p)}. Segera periksa host ini.",
                    ip=ip, port=port)
            if asset and allowed and key not in allowed:
                add("POLICY_VIOLATION", "high",
                    f"Port {_port_label(key)} di {ip} tidak sesuai kebijakan",
                    f"Port yang diizinkan untuk {asset.get('label') or ip}: "
                    f"{asset.get('allowed_ports')}. Layanan terdeteksi: {_svc_str(p)}.",
                    ip=ip, port=port)

    # ---- 2. MAC ganda dalam satu scan (indikasi ARP spoofing) ----
    by_mac = {}
    for ip, data in current.items():
        mac = data["host"].get("mac")
        if mac:
            by_mac.setdefault(mac, []).append(ip)
    for mac, ips in by_mac.items():
        if len(ips) > 1:
            add("DUPLICATE_MAC", "medium", f"Satu MAC dipakai {len(ips)} IP: {mac}",
                f"IP: {', '.join(sorted(ips))}. Bisa normal (router/VM), "
                f"tetapi juga indikasi ARP spoofing.", ip=sorted(ips)[0])

    # ---- 3. MAC berubah dibanding inventaris aset ----
    for ip, data in current.items():
        asset = assets.get(ip)
        mac = data["host"].get("mac")
        if asset and asset.get("mac") and mac and asset["mac"].upper() != mac.upper():
            add("MAC_MISMATCH", "high", f"MAC {ip} tidak cocok dengan inventaris",
                f"Terdaftar {asset['mac']}, terdeteksi {mac}. Kemungkinan konflik IP, "
                f"penggantian perangkat, atau ARP spoofing.", ip=ip)

    if previous is None:
        _add_correlated_host_findings(found)
        return found

    flagged = {(a["ip"], a["port"]) for a in found if a["port"] is not None}

    # ---- 4. Perbandingan dengan scan sebelumnya ----
    for ip, data in current.items():
        asset = assets.get(ip)
        crit = bool(asset and asset.get("critical"))
        allowed = parse_allowed(asset.get("allowed_ports")) if asset else set()
        if ip not in previous:
            # Aset terdaftar yang kembali online tidak dianggap anomali (anomali HOST_DOWN-nya
            # ditutup otomatis); host tak terdaftar sudah dilaporkan sebagai UNKNOWN_DEVICE.
            if not assets:
                add("NEW_HOST", "medium", f"Host baru muncul: {ip}",
                    f"MAC {data['host'].get('mac') or '-'} "
                    f"({data['host'].get('vendor') or '-'}), hostname "
                    f"{data['host'].get('hostname') or '-'}.", ip=ip)
            continue

        prev = previous[ip]
        pmac, cmac = prev["host"].get("mac"), data["host"].get("mac")
        if pmac and cmac and pmac != cmac and not (asset and asset.get("mac")):
            add("MAC_CHANGE", "high", f"MAC address {ip} berubah",
                f"Sebelumnya {pmac}, sekarang {cmac}.", ip=ip)

        for key, p in data["ports"].items():
            port = key[0]
            if key not in prev["ports"]:
                if (ip, port) in flagged:
                    continue  # sudah dilaporkan sebagai port mencurigakan / pelanggaran kebijakan
                if key in allowed:
                    continue  # port yang memang diizinkan kembali aktif: kondisi normal
                sev = "medium"
                detail = f"Layanan: {_svc_str(p)}."
                if port in RISKY_PORTS:
                    sev = "high"
                    detail += f" Port berisiko: {RISKY_PORTS[port]}."
                if crit:
                    sev = _bump(sev)
                add("NEW_PORT", sev, f"Port baru terbuka {_port_label(key)} di {ip}",
                    detail, ip=ip, port=port)
            else:
                old = prev["ports"][key]
                if (_svc_str(old) != _svc_str(p)):
                    add("SERVICE_CHANGE", "high" if crit else "medium",
                        f"Layanan berubah di {ip}:{_port_label(key)}",
                        f"Sebelumnya: {_svc_str(old)} → Sekarang: {_svc_str(p)}.",
                        ip=ip, port=port)

        for key in prev["ports"]:
            if key not in data["ports"]:
                if key[0] in SUSPICIOUS_PORTS or (allowed and key not in allowed):
                    continue  # port yang tidak seharusnya terbuka kini tertutup: itu perbaikan
                add("PORT_CLOSED", "high" if crit else "low",
                    f"Port {_port_label(key)} di {ip} tertutup",
                    f"Sebelumnya terbuka: {_svc_str(prev['ports'][key])}. "
                    f"Pastikan layanan ini memang sengaja dimatikan.", ip=ip, port=key[0])

    for ip, prev in previous.items():
        if ip not in current:
            asset = assets.get(ip)
            if assets and not asset:
                continue  # perangkat tak terdaftar yang pergi; sudah dilaporkan UNKNOWN_DEVICE
            crit = bool(asset and asset.get("critical"))
            name = (asset or {}).get("label") or prev["host"].get("hostname") or ""
            add("HOST_DOWN", "critical" if crit else "medium",
                f"Host tidak merespons: {ip} {('(' + name + ')') if name else ''}".strip(),
                "Host terlihat pada scan sebelumnya tetapi tidak pada scan ini. "
                "Kemungkinan mati, terputus, atau diblokir firewall.", ip=ip)

    # ---- 5. Lonjakan / penurunan jumlah host ----
    if history_host_counts:
        avg = sum(history_host_counts) / len(history_host_counts)
        cur = len(current)
        if avg >= 3 and abs(cur - avg) / avg * 100 >= spike_pct:
            arah = "naik" if cur > avg else "turun"
            add("HOST_COUNT_SPIKE", "medium", f"Jumlah host {arah} drastis: {cur} (rata-rata {avg:.1f})",
                f"Perubahan {abs(cur - avg) / avg * 100:.0f}% dibanding rata-rata "
                f"{len(history_host_counts)} scan terakhir.")
    _add_correlated_host_findings(found)
    return found
