"""Multi-host inline gateway lab with dedicated clients and a routed victim.

Replicates a physical Raspberry Pi bridging/routing between LAN hosts and an
upstream server/router using Linux network namespaces, live Scapy capture on
br-lan, unified_v1 + burst-rule classification, and nftables hook forward.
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
BENIGN_CLIENTS = (
    ("benign-1", "192.168.10.10"),
    ("benign-2", "192.168.10.11"),
)
RPI_VECTORS = (
    ("PORTSCAN", "192.168.10.20"),
    ("BRUTE_FORCE", "192.168.10.21"),
    ("DOS", "192.168.10.22"),
)
LAN_HOSTS = (
    *BENIGN_CLIENTS,
    ("lab-scan", "192.168.10.20"),
    ("lab-brute", "192.168.10.21"),
    ("lab-dos", "192.168.10.22"),
)
ALL_LAN_IPS = tuple(ip for _, ip in LAN_HOSTS)


def run_victim_services():
    """Serve FTP (max_login_fails=3), HTTP, and Echo on VICTIM_IP inside victim netns."""
    stop = Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    listeners = []

    def serve_port(port):
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((VICTIM_IP, port))
        sock.listen(512)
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
            with ThreadPoolExecutor(max_workers=64) as pool:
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
        pw_file = Path(work_dir) / f"rpi_passwords_{source.rsplit('.', 1)[1]}.txt"
        if not pw_file.exists():
            pw_file.write_text("\n".join(f"wrongpass_{i}" for i in range(45)) + "\n")
        subprocess.run(
            ["hydra", "-4", "-I", "-K", "-l", "labuser", "-P", str(pw_file),
             "-t", "4", "-w", "1", "-W", "0", "-f", f"ftp://{VICTIM_IP}:21"],
            cwd=work_dir, capture_output=True, text=True, timeout=15, check=False,
        )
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
    """Multi-host inline router gateway: 5 bridged LAN netns -> gateway (br-lan/eth-wan) -> victim netns."""

    def __init__(self, work, *, namespace_lifetime=240, block_seconds=120, admin_password="RpiPrivatePass123!"):
        super().__init__(work)
        self.hosts = {}
        self.victim_ns = None
        self.victim_srv = None
        self.namespace_lifetime = namespace_lifetime
        self.block_seconds = block_seconds
        self.admin_password = admin_password
        self.env["RPI_ADMIN_PASSWORD"] = admin_password

    def _host_pid(self, ip):
        return self.hosts[ip].pid

    def client_cmd(self, args, *, ip=None):
        if ip is None:
            for flag in ("--probe", "--source"):
                if flag in args:
                    idx = args.index(flag)
                    if idx + 1 < len(args):
                        ip = args[idx + 1]
                        break
        target_ip = ip or BENIGN_CLIENT_IP
        return ["nsenter", f"--net=/proc/{self._host_pid(target_ip)}/ns/net", sys.executable,
                "-m", "scripts.netns_virtual_rpi_gateway", *args]

    def reachable(self, ip):
        return subprocess.run(self.client_cmd(["--probe", ip], ip=ip), capture_output=True, timeout=3).returncode == 0

    def ping(self, ip):
        res = subprocess.run(["nsenter", f"--net=/proc/{self._host_pid(ip)}/ns/net", "ping",
                              "-I", ip, "-c1", "-W1", VICTIM_IP], capture_output=True, timeout=3)
        return res.returncode == 0

    def sensor_start(self, name="sensor"):
        self.sensor = self.launch([
            sys.executable, "-m", "sniffer.main", "-i", "br-lan",
            "-f", "ip",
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

        # LAN switch/bridge on the router so all LAN host packets pass through br-lan.
        command(["ip", "link", "add", "br-lan", "type", "bridge"])
        command(["ip", "addr", "add", f"{GW_LAN_IP}/24", "dev", "br-lan"])
        command(["ip", "link", "set", "br-lan", "up"])

        for host_name, ip in LAN_HOSTS:
            proc = self.launch(["unshare", "--net", "sleep", str(self.namespace_lifetime)], host_name)
            wait_until(lambda p=proc: os.readlink(f"/proc/{p.pid}/ns/net") != gw_ns)
            self.hosts[ip] = proc
            port_if = f"port-{ip.rsplit('.', 1)[1]}"
            command(["ip", "link", "add", port_if, "type", "veth", "peer", "name", "veth-client"])
            command(["ip", "link", "set", port_if, "master", "br-lan"])
            command(["ip", "link", "set", port_if, "up"])
            command(["ip", "link", "set", "veth-client", "netns", str(proc.pid)])
            host_net = ["nsenter", f"--net=/proc/{proc.pid}/ns/net"]
            command([*host_net, "ip", "link", "set", "lo", "up"])
            command([*host_net, "ip", "link", "set", "veth-client", "up"])
            command([*host_net, "ip", "addr", "add", f"{ip}/24", "dev", "veth-client"])
            command([*host_net, "ip", "route", "replace", "default", "via", GW_LAN_IP, "dev", "veth-client"])
        self.peer = self.hosts[BENIGN_CLIENT_IP]

        self.victim_ns = self.launch(["unshare", "--net", "sleep", str(self.namespace_lifetime)], "victim-ns")
        wait_until(lambda: os.readlink(f"/proc/{self.victim_ns.pid}/ns/net") != gw_ns)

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
        victim_log = open(self.work / "victim.log", "a")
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
                 "import os; from backend.database import create_database_engine, init_db, sessions_for; "
                 "from backend.models import User; from backend.manage import bootstrap_admin; "
                 "e=create_database_engine(os.environ['DATABASE_URL']); init_db(e); "
                 "s=sessions_for(e)(); has_user=s.query(User).first() is not None; s.close(); "
                 "has_user or bootstrap_admin(e,'rpi_admin','rpi@example.com',os.environ['RPI_ADMIN_PASSWORD']); "
                 "e.dispose()"], env=self.env)
        self.launch([sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1",
                     "--port", "18010", "--no-access-log", "--log-level", "warning"], "api")
        wait_until(lambda: self._api_healthy())
        self.admin_token = self.api("/api/auth/login", form={"username": "rpi_admin", "password": self.admin_password})["access_token"]

        self.sensor_start()
        before_warmup = len(self.records(BENIGN_CLIENT_IP))
        next_probe = 0.0

        def capture_ready():
            nonlocal next_probe
            if self.sensor.poll() is not None:
                raise RuntimeError("Gateway sensor exited before capture became ready")
            if len(self.records(BENIGN_CLIENT_IP)) > before_warmup:
                return True
            if time.monotonic() >= next_probe:
                command(self.client_cmd(["--probe", BENIGN_CLIENT_IP, "--warmup"], ip=BENIGN_CLIENT_IP))
                next_probe = time.monotonic() + 1
            return False

        wait_until(capture_ready, 20)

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
        else:
            _, err = proc.communicate(timeout=20)
            if proc.returncode:
                raise RuntimeError(f"Client driver failed for {vector}: {err.strip()}")
        if not record or not all(self.reachable(b_ip) for _, b_ip in BENIGN_CLIENTS) or self.ping(ip):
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

    def run_simultaneous_vectors(self, seconds=18, *, before_unblock=None):
        """Fire all 3 attacker labs simultaneously through br-lan while 2 benign hosts browse."""
        for ip in ALL_LAN_IPS:
            if not self.reachable(ip) or not self.ping(ip):
                raise RuntimeError(f"Baseline routed connectivity failed for {ip}")
        before = {ip: len(self.records(ip)) for _, ip in RPI_VECTORS}
        benign_stop = Event()
        benign_stats = {ip: {"ok": 0, "total": 0} for _, ip in BENIGN_CLIENTS}

        def benign_loop():
            while not benign_stop.is_set():
                for _, b_ip in BENIGN_CLIENTS:
                    if benign_stop.is_set():
                        break
                    try:
                        ok = subprocess.run(
                            self.client_cmd(["--probe", b_ip, "--warmup"], ip=b_ip),
                            capture_output=True, timeout=3,
                        ).returncode == 0
                    except (OSError, subprocess.TimeoutExpired):
                        ok = False
                    benign_stats[b_ip]["total"] += 1
                    benign_stats[b_ip]["ok"] += int(ok)
                benign_stop.wait(0.2)

        benign_thread = Thread(target=benign_loop, daemon=True)
        benign_thread.start()
        procs, onsets, first_drops, records_by_ip = {}, {}, {}, {}
        try:
            for vector, ip in RPI_VECTORS:
                proc = subprocess.Popen(
                    self.client_cmd(["--attack", vector, "--source", ip, "--work-dir", str(self.work)], ip=ip),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
                )
                self.processes.append(proc)
                procs[ip] = (vector, proc)
            for ip, (_, proc) in procs.items():
                onsets[ip] = json.loads(proc.stdout.readline())["onset_monotonic"]
            deadline = max(onsets.values()) + seconds
            while time.monotonic() < deadline and len(first_drops) < len(RPI_VECTORS):
                if self.sensor.poll() is not None:
                    raise RuntimeError("Gateway sensor exited unexpectedly during simultaneous storm")
                for vector, ip in RPI_VECTORS:
                    if ip in first_drops:
                        continue
                    recs = self.records(ip)[before[ip]:]
                    rec = next((r for r in recs if (r.get("firewall") or {}).get("status") == "blocked"), None)
                    if rec and not self.reachable(ip):
                        first_drops[ip] = time.monotonic()
                        records_by_ip[ip] = rec
                        _, proc = procs[ip]
                        if proc.poll() is None:
                            try:
                                os.killpg(proc.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            proc.wait(timeout=3)
                time.sleep(0.05)
            for ip, (vector, proc) in procs.items():
                if proc.poll() is None:
                    _, err = proc.communicate(timeout=20)
                    if ip not in first_drops and proc.returncode:
                        raise RuntimeError(f"Simultaneous driver failed for {vector}: {err.strip()}")
        finally:
            benign_stop.set()
            benign_thread.join(timeout=5)
            if benign_thread.is_alive():
                raise RuntimeError("Normal-client measurement did not stop")

        for vector, ip in RPI_VECTORS:
            if ip not in records_by_ip or self.ping(ip):
                raise RuntimeError(f"Simultaneous multi-lab forward drop failed for {vector} ({ip})")
        for _, b_ip in BENIGN_CLIENTS:
            if not self.reachable(b_ip) or not self.ping(b_ip) or self.blocked_record(b_ip):
                raise RuntimeError(f"Benign LAN host {b_ip} was disrupted during simultaneous attack storm")

        block_ids = {ip: records_by_ip[ip]["firewall"]["block"]["block_id"] for _, ip in RPI_VECTORS}
        wait_until(lambda: all(
            any(b["block_id"] == bid for b in self.api("/api/firewall/blocked"))
            for bid in block_ids.values()
        ))
        if before_unblock is not None:
            before_unblock(records_by_ip)
        for _, ip in RPI_VECTORS:
            if not self.reachable(ip):
                self.api(f"/api/firewall/unblock/{ip}?block_id={block_ids[ip]}", payload={})
        wait_until(lambda: all(
            any(b["block_id"] == bid for b in self.api("/api/firewall/blocked?status=UNBLOCKED"))
            for bid in block_ids.values()
        ))
        for _, ip in RPI_VECTORS:
            if not self.reachable(ip) or not self.ping(ip):
                raise RuntimeError(f"Manual unblock did not restore {ip} after simultaneous storm")
        time.sleep(0.2)

        per_vector = []
        for vector, ip in RPI_VECTORS:
            rec = records_by_ip[ip]
            decision = rec.get("decision") or {}
            enforced_threat = rec["firewall"].get("threat") or decision.get("threat") or rec["event"]["label"]
            source = "rule" if decision.get("reason", "").startswith("rule:") else "model"
            per_vector.append({
                "vector": vector,
                "source_ip": ip,
                "enforced_label": enforced_threat,
                "detection_source": source,
                "decision_reason": decision.get("reason"),
                "predicted_labels": dict(Counter(r["event"]["label"] for r in self.records(ip)[before[ip]:])),
                "forwarded_drop_verified": True,
                "manual_unblock_recovered": True,
                "mitigation_latency_seconds": round(first_drops[ip] - onsets[ip], 6),
                "status": "mitigated" if enforced_threat == vector else "misclassified_block",
            })
        benign_unaffected = all(
            stats["total"] > 0 and stats["ok"] == stats["total"]
            for stats in benign_stats.values()
        )
        return {
            "mode": "simultaneous_all_labs",
            "concurrent_attack_labs": len(RPI_VECTORS),
            "benign_hosts_unaffected": benign_unaffected,
            "benign_http_probes": benign_stats,
            "vectors": per_vector,
            "status": "mitigated" if benign_unaffected and all(
                v["status"] == "mitigated" for v in per_vector
            ) else "completed_with_gaps",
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
    parser.add_argument("--source", choices=ALL_LAN_IPS, help=argparse.SUPPRESS)
    parser.add_argument("--probe", choices=ALL_LAN_IPS, help=argparse.SUPPRESS)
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
            "mode": "virtual_raspberry_pi_inline_gateway_bridge",
            "namespaces": [
                *(f"{name} ({ip}/24)" for name, ip in LAN_HOSTS),
                f"gateway (br-lan {GW_LAN_IP}/24 / eth-wan {GW_WAN_IP}/24)",
                f"victim ({VICTIM_IP}/24)",
            ],
            "nftables_hook": "forward",
            "capture_interface": "br-lan",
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
            storm = lab.run_simultaneous_vectors(max(args.scenario_seconds, 15))
            report["simultaneous_multi_lab"] = storm
            print(json.dumps(storm), flush=True)
            report["recovery"] = lab.verify_recovery()
            seq_ok = all(s["status"] == "mitigated" for s in report["scenarios"])
            report["status"] = "ok" if (seq_ok and storm["status"] == "mitigated") else "completed_with_gaps"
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
