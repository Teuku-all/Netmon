"""Menjalankan Nmap dan mengurai hasil XML-nya."""
import ipaddress
import re
import shlex
import shutil
import subprocess
import xml.etree.ElementTree as ET

# Opsi nmap yang tidak boleh dipakai dari pengaturan web: output diatur oleh
# aplikasi, dan opsi ini bisa dipakai untuk membaca/menulis file sembarangan.
FORBIDDEN_ARG_PREFIXES = ("-o", "-iL", "-iR", "--resume", "--stylesheet", "--datadir",
                          "--script-args-file", "--excludefile", "--servicedb", "--versiondb")

TARGET_RE = re.compile(r"^[A-Za-z0-9.\-:/,*]+$")


class ScanError(Exception):
    pass


def validate_targets(targets):
    """Terima beberapa target dipisah baris, spasi, atau koma: IP, CIDR, rentang, hostname."""
    items = [t for t in re.split(r"[\s,]+", targets.strip()) if t]
    if not items:
        raise ScanError("Target scan kosong.")
    for t in items:
        if t.startswith("-") or not TARGET_RE.match(t):
            raise ScanError(f"Target tidak valid: {t!r}")
        if "/" in t:
            try:
                net = ipaddress.ip_network(t, strict=False)
            except ValueError as e:
                raise ScanError(f"CIDR tidak valid: {t!r} ({e})")
            if net.version == 4 and net.prefixlen < 16:
                raise ScanError(f"Jaringan {t} terlalu besar (minimal /16).")
    return items


def validate_args(args):
    parts = shlex.split(args)
    for p in parts:
        if p.startswith(FORBIDDEN_ARG_PREFIXES):
            raise ScanError(f"Opsi nmap tidak diizinkan: {p}")
    return parts


def build_command(nmap_bin, targets, args):
    return [nmap_bin, *validate_args(args), "-oX", "-", *validate_targets(targets)]


def run_nmap(targets, args, timeout_sec=1500, nmap_bin=None):
    nmap_bin = nmap_bin or shutil.which("nmap")
    if not nmap_bin:
        raise ScanError("Nmap tidak ditemukan. Install nmap terlebih dahulu (apt install nmap).")
    cmd = build_command(nmap_bin, targets, args)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        raise ScanError(f"Scan melebihi batas waktu {timeout_sec} detik.")
    if proc.returncode != 0 or not proc.stdout.strip():
        raise ScanError(f"Nmap gagal (kode {proc.returncode}): {proc.stderr.strip()[:500]}")
    return proc.stdout, " ".join(shlex.quote(c) for c in cmd)


def parse_nmap_xml(xml_text):
    """Ubah XML nmap menjadi list host: [{ip, mac, vendor, hostname, os_guess, state, ports:[...]}]."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        raise ScanError(f"Output XML nmap tidak bisa dibaca: {e}")

    hosts = []
    for h in root.findall("host"):
        status = h.find("status")
        state = status.get("state") if status is not None else "unknown"
        if state != "up":
            continue
        info = {"ip": None, "mac": None, "vendor": None, "hostname": None,
                "os_guess": None, "state": state, "ports": []}
        for addr in h.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6") and not info["ip"]:
                info["ip"] = addr.get("addr")
            elif addr.get("addrtype") == "mac":
                info["mac"] = (addr.get("addr") or "").upper()
                info["vendor"] = addr.get("vendor")
        hn = h.find("hostnames/hostname")
        if hn is not None:
            info["hostname"] = hn.get("name")
        osm = h.find("os/osmatch")
        if osm is not None:
            info["os_guess"] = f"{osm.get('name')} ({osm.get('accuracy')}%)"
        for p in h.findall("ports/port"):
            st = p.find("state")
            svc = p.find("service")
            info["ports"].append({
                "port": int(p.get("portid")),
                "protocol": p.get("protocol"),
                "state": st.get("state") if st is not None else "unknown",
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
            })
        if info["ip"]:
            hosts.append(info)
    return hosts
