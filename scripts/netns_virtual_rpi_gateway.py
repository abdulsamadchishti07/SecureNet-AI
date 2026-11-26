"""3-namespace virtual Raspberry Pi inline gateway lab (client -> gateway -> victim).

Replicates a physical Raspberry Pi bridging/routing between LAN hosts and an
upstream server/router using Linux network namespaces, live Scapy capture on
eth-lan, unified_v1 + burst-rule classification, and nftables hook forward.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time

from scripts.netns_multi_attack_lab import Lab, ROOT, command, wait_until
from scripts.netns_real_tools_benchmark import handle_ftp_connection

SCRIPT = Path(__file__).resolve()
GW_LAN_IP = "192.168.10.1"
GW_WAN_IP = "10.220.0.1"
VICTIM_IP = "10.220.0.10"
BENIGN_CLIENT_IP = "192.168.10.10"
RPI_VECTORS = (
    ("PORTSCAN", "192.168.10.20"),
    ("BRUTE_FORCE", "192.168.10.21"),
    ("DOS", "192.168.10.22"),
)


def run_victim_services():
    """Serve FTP (max_login_fails=3), HTTP, and Echo on VICTIM_IP inside victim netns."""
    stop = Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    listeners = []

    def serve_port(port):
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((VICTIM_IP, port))
        sock.listen(256)
        sock.settimeout(0.1)
        listeners.append(sock)

        def handle(conn):
            if port == 21:
                handle_ftp_connection(conn, max_fails=3)
                return
            with conn:
                conn.settimeout(0.3)
                try:
                    if port == 80:
                        conn.recv(4096)
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                    else:
                        conn.sendall(b"OK\n")
                except OSError:
                    pass

        def loop():
            with ThreadPoolExecutor(max_workers=16) as pool:
                while not stop.is_set():
                    try:
                        conn, _ = sock.accept()
                    except TimeoutError:
                        continue
                    except OSError:
                        return
                    pool.submit(handle, conn)

        Thread(target=loop, daemon=True).start()

    for port in (21, 80, 18080):
        serve_port(port)
    print(json.dumps({"victim_ready": True, "ip": VICTIM_IP}), flush=True)
    while not stop.is_set():
        stop.wait(0.25)
    for sock in listeners:
        sock.close()


def run_lan_attack(vector, source, work_dir):
    """Send real or bounded attack traffic from client netns toward VICTIM_IP via gateway."""
    onset = time.monotonic()
    print(json.dumps({"onset_monotonic": onset}), flush=True)
    if vector == "PORTSCAN":
        for port in range(8080, 8096):
            with socket.socket() as sock:
                sock.settimeout(0.15)
                sock.bind((source, 0))
                try:
                    sock.connect((VICTIM_IP, port))
                except OSError:
                    pass
            time.sleep(0.02)
    elif vector == "BRUTE_FORCE":
        pw_file = Path(work_dir) / "rpi_passwords.txt"
        if not pw_file.exists():
            pw_file.write_text("\n".join(f"wrongpass_{i}" for i in range(45)) + "\n")
        command(["ip", "route", "replace", f"{VICTIM_IP}/32", "via", GW_LAN_IP, "dev", "veth-client", "src", source])
        try:
            subprocess.run(
                ["hydra", "-4", "-I", "-K", "-l", "labuser", "-P", str(pw_file),
                 "-t", "4", "-w", "1", "-W", "0", "-f", f"ftp://{VICTIM_IP}:21"],
                cwd=work_dir, capture_output=True, text=True, timeout=15, check=False,
            )
        finally:
            subprocess.run(["ip", "route", "del", f"{VICTIM_IP}/32", "dev", "veth-client"],
                           capture_output=True, check=False)
    elif vector == "DOS":
        def one_req(idx):
            subprocess.run(
                ["curl", "-sS", "--interface", source, "--max-time", "0.25",
                 f"http://{VICTIM_IP}:80/?rpi={idx}"],
                capture_output=True, timeout=2, check=False,
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(one_req, range(48)))


class VirtualRpiGateway(Lab):
    """3-namespace inline virtual Raspberry Pi: client -> gateway -> victim."""

    def __init__(self, work, *, namespace_lifetime=240, block_seconds=120):
        super().__init__(work)
        self.victim_ns = None
        self.victim_srv = None
        self.namespace_lifetime = namespace_lifetime
        self.block_seconds = block_seconds

    def client_cmd(self, args):
        return ["nsenter", f"--net=/proc/{self.peer.pid}/ns/net", sys.executable,
                "-m", "scripts.netns_virtual_rpi_gateway", *args]

    def reachable(self, ip):
        return subprocess.run(self.client_cmd(["--probe", ip]), capture_output=True, timeout=3).returncode == 0

    def ping(self, ip):
        res = subprocess.run(["nsenter", f"--net=/proc/{self.peer.pid}/ns/net", "ping",
                              "-I", ip, "-c1", "-W1", VICTIM_IP], capture_output=True, timeout=3)
        return res.returncode == 0

    def sensor_start(self, name="sensor"):
        self.sensor = self.launch([
            sys.executable, "-m", "sniffer.main", "-i", "eth-lan",
            "-f", f"tcp and host {VICTIM_IP}",
            "--termination-grace", "0.1", "--predict", "--respond", "--enforce",
            "--helper-socket", str(self.work / "helper.sock"),
            "--protect", f"{GW_LAN_IP}/32",
            "--protect", f"{GW_WAN_IP}/32",
            "--protect", f"{VICTIM_IP}/32",
            "--block-seconds", str(self.block_seconds),
            "--alert-log", str(self.work / "alerts.jsonl"),
            "--outbox", str(self.work / "outbox.sqlite3"),
            "--api-url", self.api_base,
        ], name)

    def setup(self):
        command(["ip", "link", "set", "lo", "up"])
        command(["sysctl", "-w", "net.ipv4.ip_forward=1"])
        gw_ns = os.readlink("/proc/self/ns/net")

        self.peer = self.launch(["unshare", "--net", "sleep", str(self.namespace_lifetime)], "client-ns")
        self.victim_ns = self.launch(["unshare", "--net", "sleep", str(self.namespace_lifetime)], "victim-ns")
        wait_until(lambda: os.readlink(f"/proc/{self.peer.pid}/ns/net") != gw_ns)
        wait_until(lambda: os.readlink(f"/proc/{self.victim_ns.pid}/ns/net") != gw_ns)

        # LAN segment: client (192.168.10.x) <-> gateway eth-lan (192.168.10.1)
        command(["ip", "link", "add", "eth-lan", "type", "veth", "peer", "name", "veth-client"])
        command(["ip", "addr", "add", f"{GW_LAN_IP}/24", "dev", "eth-lan"])
        command(["ip", "link", "set", "eth-lan", "up"])
        command(["ip", "link", "set", "veth-client", "netns", str(self.peer.pid)])
        client_net = ["nsenter", f"--net=/proc/{self.peer.pid}/ns/net"]
        command([*client_net, "ip", "link", "set", "lo", "up"])
        command([*client_net, "ip", "link", "set", "veth-client", "up"])
        for ip in [BENIGN_CLIENT_IP, *(ip for _, ip in RPI_VECTORS)]:
            command([*client_net, "ip", "addr", "add", f"{ip}/24", "dev", "veth-client"])
        command([*client_net, "ip", "route", "replace", "default", "via", GW_LAN_IP, "dev", "veth-client"])

        # WAN segment: gateway eth-wan (10.220.0.1) <-> victim (10.220.0.10)
        command(["ip", "link", "add", "eth-wan", "type", "veth", "peer", "name", "veth-victim"])
        command(["ip", "addr", "add", f"{GW_WAN_IP}/24", "dev", "eth-wan"])
        command(["ip", "link", "set", "eth-wan", "up"])
        command(["ip", "link", "set", "veth-victim", "netns", str(self.victim_ns.pid)])
        victim_net = ["nsenter", f"--net=/proc/{self.victim_ns.pid}/ns/net"]
        command([*victim_net, "ip", "link", "set", "lo", "up"])
        command([*victim_net, "ip", "link", "set", "veth-victim", "up"])
        command([*victim_net, "ip", "addr", "add", f"{VICTIM_IP}/24", "dev", "veth-victim"])
        command([*victim_net, "ip", "route", "replace", "192.168.10.0/24", "via", GW_WAN_IP, "dev", "veth-victim"])

        # Start victim services inside victim_ns (zero firewall rules in victim).
        victim_log = open(self.work / "victim.log", "w")
        self.files.append(victim_log)
        self.victim_srv = subprocess.Popen(
            [*victim_net, sys.executable, "-m", "scripts.netns_virtual_rpi_gateway", "--victim-server"],
            stdout=subprocess.PIPE, stderr=victim_log, text=True, cwd=ROOT,
        )
        self.processes.append(self.victim_srv)
        assert json.loads(self.victim_srv.stdout.readline()).get("victim_ready") is True

        # Start privilege-separated helper with hook=forward on the virtual Raspberry Pi gateway.
        self.launch([
            "/usr/bin/python3", "-I", str(ROOT / "backend/fw_helper.py"),
            "--socket", str(self.work / "helper.sock"),
            "--hook", "forward",
            "--protect", f"{GW_LAN_IP}/32",
            "--protect", f"{GW_WAN_IP}/32",
            "--protect", f"{VICTIM_IP}/32",
            "--lease-seconds", "5",
            "--allowed-uid", str(os.getuid()),
        ], "helper")
        wait_until(lambda: (self.work / "helper.sock").exists())

        command([sys.executable, "-c",
                 "import os; from backend.database import create_database_engine, init_db; "
                 "from backend.manage import bootstrap_admin; e=create_database_engine(os.environ['DATABASE_URL']); "
                 "init_db(e); bootstrap_admin(e,'rpi_admin','rpi@example.com','RpiPrivatePass123!'); e.dispose()"], env=self.env)
        self.launch([sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1",
                     "--port", "18010", "--no-access-log", "--log-level", "warning"], "api")
        wait_until(lambda: self._api_healthy())
        self.admin_token = self.api("/api/auth/login", form={"username": "rpi_admin", "password": "RpiPrivatePass123!"})["access_token"]

        self.sensor_start()
        wait_until(lambda: (self.work / "outbox.sqlite3.lock").exists(), 20)
        time.sleep(0.8)
        command(self.client_cmd(["--probe", BENIGN_CLIENT_IP, "--warmup"]))
        wait_until(lambda: self.records(BENIGN_CLIENT_IP), 10)

    def _api_healthy(self):
        try:
            return self.api("/api/health").get("status") == "ok"
        except OSError:
            return False

    def run_vector(self, vector, ip, seconds, *, before_unblock=None):
        if not self.reachable(ip) or not self.ping(ip):
            raise RuntimeError(f"{vector}: baseline routed connectivity through virtual RPi failed")
        before = len(self.records(ip))
        proc = subprocess.Popen(
            self.client_cmd(["--attack", vector, "--source", ip, "--work-dir", str(self.work)]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        self.processes.append(proc)
        onset = json.loads(proc.stdout.readline())["onset_monotonic"]
        deadline, first_drop, record = onset + seconds, None, None
        while time.monotonic() < deadline:
            if self.sensor.poll() is not None:
                raise RuntimeError("Gateway sensor exited unexpectedly")
            recs = self.records(ip)[before:]
            record = next((r for r in recs if (r.get("firewall") or {}).get("status") == "blocked"), None)
            if record and not self.reachable(ip):
                first_drop = time.monotonic()
                break
            time.sleep(0.05)
        if first_drop is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=3)
            if vector == "BRUTE_FORCE":
                subprocess.run(["nsenter", f"--net=/proc/{self.peer.pid}/ns/net", "ip", "route",
                                "del", f"{VICTIM_IP}/32", "dev", "veth-client"], capture_output=True, check=False)
        else:
            _, err = proc.communicate(timeout=20)
            if proc.returncode:
                raise RuntimeError(f"Client driver failed for {vector}: {err.strip()}")
        if not record or not self.reachable(BENIGN_CLIENT_IP) or self.ping(ip):
            raise RuntimeError(f"Gateway forward drop verification failed for {vector}")
        block_id = record["firewall"]["block"]["block_id"]
        wait_until(lambda: any(b["block_id"] == block_id for b in self.api("/api/firewall/blocked")))
        if before_unblock is not None:
            before_unblock(record)
        if not self.reachable(ip):
            self.api(f"/api/firewall/unblock/{ip}?block_id={block_id}", payload={})
        wait_until(lambda: any(b["block_id"] == block_id for b in self.api("/api/firewall/blocked?status=UNBLOCKED")))
        if not self.reachable(ip) or not self.ping(ip):
            raise RuntimeError(f"Manual unblock did not restore forwarded path for {vector}")
        time.sleep(0.2)
        decision = record.get("decision") or {}
        enforced_threat = record["firewall"].get("threat") or decision.get("threat") or record["event"]["label"]
        source = "rule" if decision.get("reason", "").startswith("rule:") else "model"
        return {
            "vector": vector,
            "source_ip": ip,
            "target_ip": VICTIM_IP,
            "forwarded_drop_verified": True,
            "benign_client_unaffected": True,
            "manual_unblock_recovered": True,
            "enforced_label": enforced_threat,
            "detection_source": source,
            "decision_reason": decision.get("reason"),
            "mitigation_latency_seconds": round(first_drop - onset, 6),
            "predicted_labels": dict(Counter(r["event"]["label"] for r in self.records(ip)[before:])),
            "status": "mitigated" if enforced_threat == vector else "misclassified_block",
        }

    def verify_recovery(self):
        ip = RPI_VECTORS[0][1]
        proc = subprocess.Popen(
            self.client_cmd(["--attack", "PORTSCAN", "--source", ip, "--work-dir", str(self.work)]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        proc.wait(timeout=10)
        block = wait_until(lambda: next(
            (b for b in self.api("/api/firewall/blocked") if b["ip"] == ip and b["status"] == "ACTIVE"), None
        ))
        if self.reachable(ip):
            raise RuntimeError("Gateway watchdog precondition: forwarded scan was not blocked")
        self.sensor.kill()
        self.sensor.wait(timeout=5)
        wait_until(lambda: subprocess.run(["nft", "list", "table", "ip", "securenet"],
                                          capture_output=True, timeout=2).returncode != 0, 9)
        if not self.reachable(ip):
            raise RuntimeError("Watchdog did not restore forwarded traffic after SIGKILL")
        self.sensor_start("restarted-sensor")
        wait_until(lambda: any(b["block_id"] == block["block_id"] for b in self.api("/api/firewall/blocked?status=ROLLED_BACK")))
        self.sensor.terminate()
        self.sensor.wait(timeout=10)
        if self.sensor.returncode != 0:
            raise RuntimeError("SIGTERM did not cleanly shut down virtual RPi sensor")
        return {"sigkill_rollback_recovered": True, "startup_db_reconciled": True, "sigterm_exit_code": 0}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "reports/sprint9/virtual_rpi_gateway.json")
    parser.add_argument("--scenario-seconds", type=float, default=10)
    parser.add_argument("--require-all-detected", action="store_true")
    parser.add_argument("--parent-netns", help=argparse.SUPPRESS)
    parser.add_argument("--victim-server", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--attack", choices=[v for v, _ in RPI_VECTORS], help=argparse.SUPPRESS)
    parser.add_argument("--source", choices=[BENIGN_CLIENT_IP, *(ip for _, ip in RPI_VECTORS)], help=argparse.SUPPRESS)
    parser.add_argument("--probe", choices=[BENIGN_CLIENT_IP, *(ip for _, ip in RPI_VECTORS)], help=argparse.SUPPRESS)
    parser.add_argument("--warmup", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--work-dir", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.victim_server:
        links = json.loads(command(["ip", "-j", "link", "show"]).stdout)
        if {link["ifname"] for link in links} != {"lo", "veth-victim"}:
            parser.error("--victim-server requires the isolated victim namespace")
        run_victim_services()
        return
    if args.probe or args.attack:
        links = json.loads(command(["ip", "-j", "link", "show"]).stdout)
        if {link["ifname"] for link in links} != {"lo", "veth-client"}:
            parser.error("Internal client commands require the private client namespace")
    if args.probe:
        try:
            with socket.socket() as sock:
                sock.settimeout(0.25)
                sock.bind((args.probe, 0))
                sock.connect((VICTIM_IP, 80 if args.warmup else 18080))
                if args.warmup:
                    sock.sendall(b"GET /warmup HTTP/1.0\r\n\r\n")
                    if b"200 OK" not in sock.recv(64):
                        raise OSError("Unexpected warmup reply")
                elif sock.recv(8) != b"OK\n":
                    raise OSError("Unexpected probe reply")
        except OSError:
            raise SystemExit(1)
        return
    if args.attack:
        if not args.source or not args.work_dir:
            parser.error("--source and --work-dir are required for --attack")
        run_lan_attack(args.attack, args.source, args.work_dir)
        return

    interfaces = json.loads(command(["ip", "-j", "link", "show"]).stdout)
    if (not args.parent_netns or os.readlink("/proc/self/ns/net") == args.parent_netns
            or {link["ifname"] for link in interfaces} != {"lo"}):
        parser.error("Run scripts/netns_virtual_rpi_gateway.sh: a fresh gateway namespace is required")

    os.chdir(ROOT)
    (ROOT / "runtime").mkdir(exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    report = {
        "schema_version": 1,
        "status": "error",
        "topology": {
            "mode": "virtual_raspberry_pi_inline_gateway",
            "namespaces": ["client (192.168.10.0/24)", "gateway (eth-lan 192.168.10.1 / eth-wan 10.220.0.1)", "victim (10.220.0.10)"],
            "nftables_hook": "forward",
            "capture_interface": "eth-lan",
        },
        "scenarios": [],
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "source_hashes": {
            str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (SCRIPT, ROOT / "scripts/netns_virtual_rpi_gateway.sh",
                         ROOT / "ml_engine/models/unified_v1/inference_bundle.pkl")
        },
    }
    with tempfile.TemporaryDirectory(prefix="securenet-rpi-", dir=ROOT / "runtime") as directory:
        lab = VirtualRpiGateway(Path(directory))
        try:
            lab.setup()
            for vector, ip in RPI_VECTORS:
                res = lab.run_vector(vector, ip, args.scenario_seconds)
                report["scenarios"].append(res)
                print(json.dumps(res), flush=True)
            report["recovery"] = lab.verify_recovery()
            report["status"] = "ok" if all(s["status"] == "mitigated" for s in report["scenarios"]) else "completed_with_gaps"
        except (Exception, KeyboardInterrupt) as exc:
            report["error"] = f"{type(exc).__name__}: {exc}"
            for name in ("sensor", "restarted-sensor", "helper", "api", "victim"):
                path = lab.work / f"{name}.log"
                if path.exists():
                    print(f"{name}: {path.read_text()[-1500:]}", file=sys.stderr)
        finally:
            lab.close()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "report": str(args.output)}))
    if report["status"] == "error":
        raise SystemExit(1)
    if args.require_all_detected and report["status"] != "ok":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
