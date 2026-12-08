"""Mode simulasi (NETMON_MOCK=1): menghasilkan XML bergaya nmap tanpa benar-benar
memindai jaringan. Berguna untuk demo dan pengujian dashboard."""
import random

BASE = [
    ("192.168.10.1", "00:1A:2B:00:00:01", "MikroTik", "gateway.lan",
     [(22, "ssh", "OpenSSH", "8.9"), (53, "domain", "dnsmasq", "2.89"), (80, "http", "MikroTik httpd", "")]),
    ("192.168.10.5", "00:1A:2B:00:00:05", "Dell", "srv-web.lan",
     [(22, "ssh", "OpenSSH", "9.6"), (80, "http", "nginx", "1.24.0"), (443, "https", "nginx", "1.24.0")]),
    ("192.168.10.6", "00:1A:2B:00:00:06", "Dell", "srv-db.lan",
     [(22, "ssh", "OpenSSH", "9.6"), (5432, "postgresql", "PostgreSQL DB", "16.2")]),
    ("192.168.10.7", "00:1A:2B:00:00:07", "HP", "fileserver.lan",
     [(22, "ssh", "OpenSSH", "9.6"), (445, "microsoft-ds", "Samba smbd", "4.19")]),
    ("192.168.10.20", "00:1A:2B:00:00:20", "HP", "printer-lt2.lan",
     [(80, "http", "HP printer httpd", ""), (9100, "jetdirect", "", "")]),
    ("192.168.10.31", "00:1A:2B:00:00:31", "Lenovo", "pc-admin01.lan", [(3389, "ms-wbt-server", "Microsoft Terminal Services", "")]),
    ("192.168.10.32", "00:1A:2B:00:00:32", "Lenovo", "pc-keuangan.lan", []),
    ("192.168.10.40", "00:1A:2B:00:00:40", "Hikvision", "cctv-lobi.lan",
     [(80, "http", "Hikvision Web", ""), (554, "rtsp", "", "")]),
]

EVENTS = ["rogue_host", "backdoor", "port_closed", "version_change", "host_down",
          "new_risky_port", "mac_spoof"]


def generate_xml(seed=None, quiet=False):
    """quiet=True menghasilkan jaringan "bersih" tanpa kejadian anomali (untuk baseline)."""
    rnd = random.Random(seed)
    hosts = [list(h) for h in BASE]
    hosts = [[ip, mac, vendor, name, list(ports)] for ip, mac, vendor, name, ports in hosts]

    # Sekitar 60% scan normal, sisanya memunculkan 1–2 kejadian anomali.
    events = rnd.sample(EVENTS, k=rnd.choice([1, 2])) if rnd.random() < 0.4 else []
    if quiet:
        events = []
    for ev in events:
        if ev == "rogue_host":
            hosts.append(["192.168.10.%d" % rnd.randint(100, 199), "DE:AD:BE:EF:%02X:%02X" %
                          (rnd.randint(0, 255), rnd.randint(0, 255)), "Raspberry Pi Trading", None,
                          [(22, "ssh", "OpenSSH", "8.4p1 Raspbian")]])
        elif ev == "backdoor":
            rnd.choice(hosts)[4].append((4444, "krb524", "", ""))
        elif ev == "port_closed":
            h = rnd.choice([h for h in hosts if h[4]])
            h[4].pop()
        elif ev == "version_change":
            hosts[1][4][1] = (80, "http", "Apache httpd", "2.4.41")
        elif ev == "host_down":
            hosts.pop(rnd.randint(1, len(hosts) - 1))
        elif ev == "new_risky_port":
            rnd.choice(hosts)[4].append((23, "telnet", "BusyBox telnetd", ""))
        elif ev == "mac_spoof":
            hosts[0][1] = "AA:BB:CC:%02X:%02X:%02X" % tuple(rnd.randint(0, 255) for _ in range(3))

    out = ['<?xml version="1.0"?>', '<nmaprun scanner="nmap" args="mock">']
    for ip, mac, vendor, name, ports in hosts:
        out.append('<host><status state="up"/>')
        out.append(f'<address addr="{ip}" addrtype="ipv4"/>')
        out.append(f'<address addr="{mac}" addrtype="mac" vendor="{vendor}"/>')
        if name:
            out.append(f'<hostnames><hostname name="{name}" type="PTR"/></hostnames>')
        out.append("<ports>")
        for port, svc, prod, ver in ports:
            out.append(f'<port protocol="tcp" portid="{port}"><state state="open"/>'
                       f'<service name="{svc}" product="{prod}" version="{ver}"/></port>')
        out.append("</ports></host>")
    out.append("</nmaprun>")
    return "\n".join(out)
