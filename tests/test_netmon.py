import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import anomaly, scanner  # noqa: E402
from netmon.db import Database  # noqa: E402

XML = """<?xml version="1.0"?><nmaprun>
<host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>
<address addr="aa:bb:cc:00:00:01" addrtype="mac" vendor="Cisco"/>
<hostnames><hostname name="gw"/></hostnames>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="80"><state state="closed"/></port></ports></host>
<host><status state="down"/><address addr="10.0.0.9" addrtype="ipv4"/></host>
</nmaprun>"""


def snap(hosts):
    """hosts: {ip: (mac, [(port, svc)])}"""
    return {ip: {"host": {"ip": ip, "mac": mac},
                 "ports": {(p, "tcp"): {"port": p, "protocol": "tcp", "service": s} for p, s in ports}}
            for ip, (mac, ports) in hosts.items()}


def types(found):
    return sorted(a["type"] for a in found)


class ScannerTests(unittest.TestCase):
    def test_parse(self):
        hosts = scanner.parse_nmap_xml(XML)
        self.assertEqual(len(hosts), 1)
        h = hosts[0]
        self.assertEqual((h["ip"], h["mac"], h["vendor"], h["hostname"]), ("10.0.0.1", "AA:BB:CC:00:00:01", "Cisco", "gw"))
        self.assertEqual([p["port"] for p in h["ports"] if p["state"] == "open"], [22])

    def test_target_validation(self):
        self.assertEqual(scanner.validate_targets("10.0.0.0/24, 10.1.1.1-20 host.lan"),
                         ["10.0.0.0/24", "10.1.1.1-20", "host.lan"])
        for bad in ["", "10.0.0.0/8", "-iL /etc/passwd", "10.0.0.1;rm -rf /", "$(id)"]:
            with self.assertRaises(scanner.ScanError, msg=bad):
                scanner.validate_targets(bad)

    def test_args_validation(self):
        scanner.validate_args("-sV -T4 --top-ports 100 -O --open")
        for bad in ["-oN /tmp/x", "-iL list.txt", "--datadir /tmp", "--resume x"]:
            with self.assertRaises(scanner.ScanError, msg=bad):
                scanner.validate_args(bad)

    def test_command_has_no_shell(self):
        cmd = scanner.build_command("/usr/bin/nmap", "10.0.0.1", "-sV")
        self.assertEqual(cmd, ["/usr/bin/nmap", "-sV", "-oX", "-", "10.0.0.1"])


class AnomalyTests(unittest.TestCase):
    def test_first_scan_no_baseline_is_quiet(self):
        cur = snap({"10.0.0.1": ("A", [(22, "ssh")])})
        self.assertEqual(anomaly.detect(cur, None, {}), [])

    def test_new_host_port_and_down(self):
        prev = snap({"10.0.0.1": ("A", [(22, "ssh")]), "10.0.0.2": ("B", [])})
        cur = snap({"10.0.0.1": ("A", [(22, "ssh"), (23, "telnet")]), "10.0.0.3": ("C", [])})
        found = anomaly.detect(cur, prev, {})
        self.assertEqual(types(found), ["HOST_DOWN", "NEW_HOST", "NEW_PORT"])
        telnet = next(a for a in found if a["type"] == "NEW_PORT")
        self.assertEqual(telnet["severity"], "high")  # port berisiko

    def test_backdoor_port_is_critical(self):
        cur = snap({"10.0.0.1": ("A", [(4444, "")])})
        found = anomaly.detect(cur, None, {})
        self.assertEqual(found[0]["type"], "SUSPICIOUS_PORT")
        self.assertEqual(found[0]["severity"], "critical")

    def test_service_change_and_closed(self):
        prev = snap({"10.0.0.1": ("A", [(22, "ssh"), (80, "http")])})
        cur = snap({"10.0.0.1": ("A", [(22, "telnet")])})
        self.assertEqual(types(anomaly.detect(cur, prev, {})), ["PORT_CLOSED", "SERVICE_CHANGE"])

    def test_mac_change_and_duplicate(self):
        prev = snap({"10.0.0.1": ("A", []), "10.0.0.2": ("B", [])})
        cur = snap({"10.0.0.1": ("X", []), "10.0.0.2": ("X", [])})
        t = types(anomaly.detect(cur, prev, {}))
        self.assertIn("MAC_CHANGE", t)
        self.assertIn("DUPLICATE_MAC", t)

    def test_assets_policy_unknown_and_critical_down(self):
        assets = {"10.0.0.1": {"ip": "10.0.0.1", "mac": "A", "allowed_ports": "22/tcp", "critical": 0},
                  "10.0.0.2": {"ip": "10.0.0.2", "mac": None, "allowed_ports": "", "critical": 1, "label": "DB"}}
        prev = snap({"10.0.0.1": ("A", [(22, "ssh")]), "10.0.0.2": ("B", [])})
        cur = snap({"10.0.0.1": ("A", [(22, "ssh"), (8080, "http")]), "10.0.0.66": ("Z", [])})
        found = anomaly.detect(cur, prev, assets)
        t = types(found)
        self.assertIn("POLICY_VIOLATION", t)
        self.assertIn("UNKNOWN_DEVICE", t)
        down = next(a for a in found if a["type"] == "HOST_DOWN")
        self.assertEqual(down["severity"], "critical")

    def test_allowed_port_noise_suppressed(self):
        assets = {"10.0.0.1": {"ip": "10.0.0.1", "mac": "A", "allowed_ports": "22/tcp,80/tcp", "critical": 0}}
        # port 80 (diizinkan) kembali aktif, port 23 (tak diizinkan) ditutup -> tidak ada anomali
        prev = snap({"10.0.0.1": ("A", [(22, "ssh"), (23, "telnet")])})
        cur = snap({"10.0.0.1": ("A", [(22, "ssh"), (80, "http")])})
        self.assertEqual(anomaly.detect(cur, prev, assets), [])

    def test_host_count_spike(self):
        cur = snap({f"10.0.0.{i}": (str(i), []) for i in range(20)})
        prev = snap({f"10.0.0.{i}": (str(i), []) for i in range(20)})
        found = anomaly.detect(cur, prev, {}, history_host_counts=[10, 10, 10])
        self.assertIn("HOST_COUNT_SPIKE", types(found))


class ServiceTests(unittest.TestCase):
    def test_dedup_and_auto_resolve(self):
        from netmon.service import ScanService
        with tempfile.TemporaryDirectory() as d:
            db = Database(os.path.join(d, "t.db"))
            svc = ScanService(db)
            a = {"type": "SUSPICIOUS_PORT", "severity": "critical", "ip": "10.0.0.1", "port": 4444,
                 "title": "x", "detail": "y"}
            self.assertEqual(len(svc._store_anomalies(None, [a])), 1)
            self.assertEqual(len(svc._store_anomalies(None, [a])), 0)  # tidak dikirim ulang
            row = db.query("SELECT * FROM anomalies", one=True)
            self.assertEqual(row["occurrences"], 2)
            svc._auto_resolve(snap({"10.0.0.1": ("A", [(22, "ssh")])}))
            self.assertEqual(db.query("SELECT status FROM anomalies", one=True)["status"], "resolved")


class DatabaseToolsTests(unittest.TestCase):
    def test_seed_demo_stats_and_backup(self):
        from netmon import alerts
        from netmon.seed import SeedError, seed_demo
        with tempfile.TemporaryDirectory() as d:
            db = Database(os.path.join(d, "t.db"))
            real_dispatch = alerts.dispatch
            n = seed_demo(db, hours=6, interval_minutes=30, log=lambda *_: None)
            self.assertIs(alerts.dispatch, real_dispatch)          # dipulihkan setelah pengisian
            self.assertEqual(n, 12)
            st = db.stats()
            self.assertEqual(st["counts"]["scans"], 12)
            self.assertEqual(st["counts"]["assets"], 8)
            self.assertGreater(st["size_bytes"], 0)
            # waktu dimundurkan: scan tersebar sekitar 6 jam, urut sesuai id
            starts = [r["started_at"] for r in db.query("SELECT started_at FROM scans ORDER BY id")]
            self.assertEqual(starts, sorted(starts))
            self.assertLess(starts[0], starts[-1])
            with self.assertRaises(SeedError):                     # tidak menimpa data tanpa --reset
                seed_demo(db, hours=6, log=lambda *_: None)
            self.assertEqual(seed_demo(db, hours=2, reset=True, log=lambda *_: None), 4)

            dest = os.path.join(d, "backup.db")
            db.backup_to(dest)
            self.assertEqual(Database(dest).stats()["counts"]["scans"], 4)


if __name__ == "__main__":
    unittest.main()
