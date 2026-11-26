"""Repeated real-tool netns benchmark with concurrent benign exposure measurement.

Run through scripts/netns_real_tools_benchmark.sh. Never alters host firewall,
host services, configured PostgreSQL, or frozen serving model artifacts.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time

from scripts.netns_multi_attack_lab import Lab, ROOT, TARGET, VECTORS, command, wait_until

SCRIPT = Path(__file__).resolve()
BENIGN_IPS = ("10.210.0.10", "10.210.0.11", "10.210.0.12")
PORT_SCAN_RANGE = (8080, 8095)


def handle_ftp_connection(connection, max_fails=3):
    """RFC-959 FTP dialogue enforcing max_login_fails per socket so hydra reconnects."""
    with connection:
        connection.settimeout(0.5)
        fails = 0
        try:
            connection.sendall(b"220 SecureNet lab FTP ready\r\n")
            buf = b""
            while True:
                chunk = connection.recv(1024)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    raw, buf = buf.split(b"\n", 1)
                    cmd = raw.decode("ascii", errors="ignore").strip().upper()
                    verb = cmd.split(" ", 1)[0] if cmd else ""
                    if verb == "USER":
                        connection.sendall(b"331 Password required\r\n")
                    elif verb == "PASS":
                        connection.sendall(b"530 Login incorrect\r\n")
                        fails += 1
                        if fails >= max_fails:
                            return
                    elif verb == "QUIT":
                        connection.sendall(b"221 Goodbye\r\n")
                        return
                    else:
                        connection.sendall(b"502 Command not implemented\r\n")
        except OSError:
            return


def summarize_latencies(values):
    """Return min/median/p95/max summary stats (seconds) for finite numeric latencies."""
    clean = sorted(float(v) for v in values if v is not None and math.isfinite(v))
    if not clean:
        return {"count": 0, "min": None, "median": None, "p95": None, "max": None}
    n = len(clean)
    mid = clean[n // 2] if n % 2 else (clean[n // 2 - 1] + clean[n // 2]) / 2.0
    p95_idx = min(n - 1, math.ceil(0.95 * n) - 1)
    return {
        "count": n,
        "min": round(clean[0], 6),
        "median": round(mid, 6),
        "p95": round(clean[p95_idx], 6),
        "max": round(clean[-1], 6),
    }


def summarize_trials(trials, benign_ips=BENIGN_IPS):
    """Aggregate per-vector detection rate, source mix, latencies, and false-block exposure."""
    by_vector = {}
    for vector, _ip in VECTORS:
        entries = [t["scenarios"][vector] for t in trials if vector in t.get("scenarios", {})]
        mitigated = [e for e in entries if e.get("status") == "mitigated"]
        latencies = [e.get("mitigation_latency_seconds") for e in mitigated]
        sources = dict(Counter(e.get("detection_source", "none") for e in mitigated))
        by_vector[vector] = {
            "tool": entries[0]["tool"] if entries else None,
            "trials": len(entries),
            "mitigated": len(mitigated),
            "mitigation_rate": round(len(mitigated) / len(entries), 4) if entries else 0.0,
            "detection_sources": sources,
            "latency_seconds": summarize_latencies(latencies),
        }
    total_false_blocks = sum(len(t.get("benign_exposure", {}).get("false_blocked_ips", [])) for t in trials)
    total_benign_probes = sum(t.get("benign_exposure", {}).get("requests_attempted", 0) for t in trials)
    total_benign_ok = sum(t.get("benign_exposure", {}).get("requests_succeeded", 0) for t in trials)
    source_trials = len(trials) * len(benign_ips)
    return {
        "by_vector": by_vector,
        "benign_exposure": {
            "benign_ips": list(benign_ips),
            "source_trials": source_trials,
            "false_blocked_source_trials": total_false_blocks,
            "false_block_rate": round(total_false_blocks / source_trials, 6) if source_trials else 0.0,
            "requests_attempted": total_benign_probes,
            "requests_succeeded": total_benign_ok,
        },
    }


def run_attack_tool(vector, source, work_dir):
    """Execute one real-tool or bounded fallback vector inside the peer netns."""
    nmap = shutil.which("nmap") if vector == "PORTSCAN" else None
    tool_used = {"PORTSCAN": "nmap" if nmap else "python-tcp-connect",
                 "BRUTE_FORCE": "hydra", "DOS": "curl-concurrent"}[vector]
    onset = time.monotonic()
    print(json.dumps({"onset_monotonic": onset, "tool": tool_used}), flush=True)

    if vector == "PORTSCAN":
        if nmap:
            subprocess.run(
                [nmap, "-sT", "-Pn", "-n", "-e", "veth-peer", "-S", source,
                 "-p", f"{PORT_SCAN_RANGE[0]}-{PORT_SCAN_RANGE[1]}", TARGET],
                capture_output=True, text=True, timeout=12, check=False,
            )
        else:
            for port in range(PORT_SCAN_RANGE[0], PORT_SCAN_RANGE[1] + 1):
                with socket.socket() as sock:
                    sock.settimeout(0.15)
                    sock.bind((source, 0))
                    try:
                        sock.connect((TARGET, port))
                    except OSError:
                        pass
                time.sleep(0.02)
    elif vector == "BRUTE_FORCE":
        pw_file = Path(work_dir) / "passwords.txt"
        if not pw_file.exists():
            pw_file.write_text("\n".join(f"wrongpass_{i}" for i in range(45)) + "\n")
        # Hydra has no source-IP flag; bind via /32 route src while benign uses --interface.
        command(["ip", "route", "replace", f"{TARGET}/32", "dev", "veth-peer", "src", source])
        try:
            subprocess.run(
                ["hydra", "-4", "-I", "-K", "-l", "labuser", "-P", str(pw_file),
                 "-t", "4", "-w", "1", "-W", "0", "-f", f"ftp://{TARGET}:21"],
                cwd=work_dir, capture_output=True, text=True, timeout=15, check=False,
            )
        finally:
            subprocess.run(["ip", "route", "del", f"{TARGET}/32", "dev", "veth-peer"],
                           capture_output=True, check=False)
    elif vector == "DOS":

        def fire_curl(idx):
            subprocess.run(
                ["curl", "-sS", "--interface", source, "--max-time", "0.25",
                 f"http://{TARGET}:80/?bench={idx}"],
                capture_output=True, timeout=2, check=False,
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(fire_curl, range(48)))


class RealToolsLab(Lab):
    def __init__(self, work, no_burst_rules=False, save_pcaps=None):
        super().__init__(work)
        self.no_burst_rules = no_burst_rules
        self.save_pcaps = Path(save_pcaps) if save_pcaps else None
        self.tool_names = {}

    def serve(self, port):
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((TARGET, port))
        listener.listen(256)
        listener.settimeout(0.1)
        self.servers.append(listener)

        def handle(connection):
            if port == 21:
                handle_ftp_connection(connection)
                return
            with connection:
                connection.settimeout(0.3)
                try:
                    if port == 80:
                        connection.recv(4096)
                        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                    else:
                        connection.sendall(b"OK\n")
                except OSError:
                    pass

        def loop():
            with ThreadPoolExecutor(max_workers=16) as pool:
                while not self.stop.is_set():
                    try:
                        connection, _ = listener.accept()
                    except TimeoutError:
                        continue
                    except OSError:
                        return
                    pool.submit(handle, connection)

        Thread(target=loop, daemon=True).start()

    def sensor_start(self, name="sensor"):
        args = [
            sys.executable, "-m", "sniffer.main", "-i", "veth-sensor",
            "-f", f"tcp and (portrange {PORT_SCAN_RANGE[0]}-{PORT_SCAN_RANGE[1]} or port 21 or port 80)",
            "--termination-grace", "0.1", "--predict", "--respond", "--enforce",
            "--helper-socket", str(self.work / "helper.sock"), "--protect", TARGET + "/32",
            "--response-confidence", "0.90", "--response-min-flows", "3", "--response-window", "60",
            "--block-seconds", "120", "--alert-log", str(self.work / "alerts.jsonl"),
            "--outbox", str(self.work / "outbox.sqlite3"), "--api-url", self.api_base,
        ]
        if self.no_burst_rules:
            args.append("--no-burst-rules")
        self.sensor = self.launch(args, name)

    def setup(self):
        command(["ip", "link", "set", "lo", "up"])
        self.peer = self.launch(["unshare", "--net", "sleep", "360"], "peer")
        wait_until(lambda: os.readlink(f"/proc/{self.peer.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
        command(["ip", "link", "add", "veth-sensor", "type", "veth", "peer", "name", "veth-peer"])
        command(["ip", "addr", "add", TARGET + "/24", "dev", "veth-sensor"])
        command(["ip", "link", "set", "veth-sensor", "up"])
        command(["ip", "link", "set", "veth-peer", "netns", str(self.peer.pid)])
        peer_ip = ["nsenter", f"--net=/proc/{self.peer.pid}/ns/net", "ip"]
        command([*peer_ip, "link", "set", "lo", "up"])
        command([*peer_ip, "link", "set", "veth-peer", "up"])
        for ip in [ip for _, ip in VECTORS] + ["10.210.0.5", *BENIGN_IPS]:
            command([*peer_ip, "addr", "add", ip + "/24", "dev", "veth-peer"])
        self.launch(["/usr/bin/python3", "-I", str(ROOT / "backend/fw_helper.py"),
                     "--socket", str(self.work / "helper.sock"), "--protect", TARGET + "/32",
                     "--lease-seconds", "5", "--allowed-uid", str(os.getuid())], "helper")
        wait_until(lambda: (self.work / "helper.sock").exists())
        command([sys.executable, "-c",
                 "import os; from backend.database import create_database_engine, init_db; "
                 "from backend.manage import bootstrap_admin; e=create_database_engine(os.environ['DATABASE_URL']); "
                 "init_db(e); bootstrap_admin(e,'lab_admin','lab@example.com','LabPrivatePass123!'); e.dispose()"], env=self.env)
        self.launch([sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1",
                     "--port", "18010", "--no-access-log", "--log-level", "warning"], "api")

        def healthy():
            try:
                return self.api("/api/health").get("status") == "ok"
            except OSError:
                return False

        wait_until(healthy)
        self.admin_token = self.api("/api/auth/login", form={"username": "lab_admin", "password": "LabPrivatePass123!"})["access_token"]
        for port in (18080, 21, 80):
            self.serve(port)
        self.sensor_start()
        wait_until(lambda: (self.work / "outbox.sqlite3.lock").exists(), 20)
        time.sleep(0.8)
        command(self.peer_cmd(["--probe", "10.210.0.5", "--warmup"]))
        wait_until(lambda: self.records("10.210.0.5"), 10)

    def peer_cmd(self, args):
        return ["nsenter", f"--net=/proc/{self.peer.pid}/ns/net", sys.executable,
                "-m", "scripts.netns_real_tools_benchmark", *args]

    def reachable(self, ip):
        return subprocess.run(self.peer_cmd(["--probe", ip]), capture_output=True, timeout=3).returncode == 0

    def scenario_real(self, vector, ip, seconds):
        tcp_ok, ping_ok = self.reachable(ip), self.ping(ip)
        if not tcp_ok or not ping_ok:
            nft_state = subprocess.run(["nft", "list", "set", "ip", "securenet", "blocked_ips"],
                                       capture_output=True, text=True).stdout.strip()
            raise RuntimeError(
                f"{vector}: baseline connectivity failed (tcp={tcp_ok}, ping={ping_ok}, nft={nft_state!r})"
            )
        before_count = len(self.records(ip))
        process = subprocess.Popen(
            self.peer_cmd(["--attack", vector, "--source", ip, "--work-dir", str(self.work)]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        self.processes.append(process)
        meta = json.loads(process.stdout.readline())
        onset = meta["onset_monotonic"]
        tool_name = meta.get("tool", vector.lower())
        deadline, first_drop, record = onset + seconds, None, None
        while time.monotonic() < deadline:
            if self.sensor.poll() is not None:
                raise RuntimeError("Live sensor exited unexpectedly")
            all_records = self.records(ip)[before_count:]
            record = next((r for r in all_records if (r.get("firewall") or {}).get("status") == "blocked"), None)
            if record and not self.reachable(ip):
                first_drop = time.monotonic()
                break
            time.sleep(0.05)
        if first_drop is not None and process.poll() is None:
            # Terminate the whole session group so child workers (e.g. hydra) cannot linger past route cleanup.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=3)
            if vector == "BRUTE_FORCE":
                subprocess.run(["nsenter", f"--net=/proc/{self.peer.pid}/ns/net", "ip", "route",
                                "del", f"{TARGET}/32", "dev", "veth-peer"], capture_output=True, check=False)
        else:
            _, err = process.communicate(timeout=20)
            if process.returncode:
                raise RuntimeError(f"Real-tool driver failed for {vector} (rc={process.returncode}): {err.strip()}")

        new_records = self.records(ip)[before_count:]
        labels = dict(Counter(r["event"]["label"] for r in new_records))
        result = {
            "vector": vector, "tool": tool_name, "source_ip": ip, "baseline_reachable": True,
            "predicted_labels": labels, "emitted_flows": len(new_records),
            "observation_seconds": seconds, "mitigation_latency_seconds": None,
            "packet_drop_verified": False, "manual_unblock_recovered": None,
            "classification_match": False, "status": "missed",
        }
        if not record:
            if not self.reachable(ip):
                raise RuntimeError("Connectivity failed without an audited enforcement action")
            return result
        elements = json.loads(command(["nft", "-j", "list", "set", "ip", "securenet", "blocked_ips"]).stdout)
        if ip not in json.dumps(elements) or first_drop is None or self.ping(ip):
            raise RuntimeError("Audited block was not confirmed by nftables and packet probes")
        action = record["firewall"]
        block_id = action["block"]["block_id"]
        wait_until(lambda: any(b["block_id"] == block_id for b in self.api("/api/firewall/blocked")))
        self.api("/api/firewall/unblock/" + ip + "?block_id=" + block_id, payload={})
        wait_until(lambda: any(b["block_id"] == block_id for b in self.api("/api/firewall/blocked?status=UNBLOCKED")))
        if not self.reachable(ip) or not self.ping(ip):
            raise RuntimeError("Manual unblock did not restore traffic")
        # Clear sensor burst/window evidence gap briefly so subsequent trials start from clean unblock state.
        time.sleep(0.2)
        decision = record.get("decision") or {}
        enforced_threat = action.get("threat") or decision.get("threat") or record["event"]["label"]
        detection_source = "rule" if decision.get("reason", "").startswith("rule:") else "model"
        result.update(
            status="mitigated" if enforced_threat == vector else "misclassified_block",
            classification_match=enforced_threat == vector,
            enforced_label=enforced_threat, detection_source=detection_source,
            decision_reason=decision.get("reason"), packet_drop_verified=True,
            mitigation_latency_seconds=round(first_drop - onset, 6), manual_unblock_recovered=True,
        )
        return result

    def run_trial(self, trial_idx, scenario_seconds):
        trial_stop = Event()
        benign_stats = {"attempted": 0, "succeeded": 0}
        tcpdump_proc = None
        if trial_idx == 1 and self.save_pcaps and shutil.which("tcpdump"):
            self.save_pcaps.mkdir(parents=True, exist_ok=True)
            pcap_file = self.save_pcaps / "real_tools_trial1.pcap"
            tcpdump_proc = subprocess.Popen(
                ["tcpdump", "-Z", "root", "-i", "veth-sensor", "-U", "-n", "-w", str(pcap_file)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            time.sleep(0.3)

        def benign_worker():
            idx = 0
            while not trial_stop.is_set():
                ip = BENIGN_IPS[idx % len(BENIGN_IPS)]
                idx += 1
                benign_stats["attempted"] += 1
                res = subprocess.run(
                    ["nsenter", f"--net=/proc/{self.peer.pid}/ns/net",
                     "curl", "-sS", "-f", "--interface", ip, "--max-time", "0.4", f"http://{TARGET}:80/health"],
                    capture_output=True, timeout=2, check=False,
                )
                if res.returncode == 0:
                    benign_stats["succeeded"] += 1
                trial_stop.wait(0.45)

        worker = Thread(target=benign_worker, daemon=True)
        worker.start()
        scenarios = {}
        try:
            for vector, ip in VECTORS:
                scenarios[vector] = self.scenario_real(vector, ip, scenario_seconds)
        finally:
            trial_stop.set()
            worker.join(timeout=3)
            if tcpdump_proc is not None:
                tcpdump_proc.terminate()
                tcpdump_proc.wait(timeout=5)

        false_blocked = [ip for ip in BENIGN_IPS if not self.reachable(ip) or not self.ping(ip)]
        elements_text = command(["nft", "list", "set", "ip", "securenet", "blocked_ips"]).stdout
        for ip in BENIGN_IPS:
            if ip in elements_text and ip not in false_blocked:
                false_blocked.append(ip)
        return {
            "trial": trial_idx,
            "scenarios": scenarios,
            "benign_exposure": {
                "requests_attempted": benign_stats["attempted"],
                "requests_succeeded": benign_stats["succeeded"],
                "false_blocked_ips": false_blocked,
            },
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "reports/sprint9/real_tools_benchmark.json")
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--scenario-seconds", type=float, default=10)
    parser.add_argument("--no-burst-rules", action="store_true")
    parser.add_argument("--save-pcaps", type=Path, default=None)
    parser.add_argument("--require-all-detected", action="store_true")
    parser.add_argument("--parent-netns", help=argparse.SUPPRESS)
    parser.add_argument("--attack", choices=[v for v, _ in VECTORS], help=argparse.SUPPRESS)
    parser.add_argument("--source", choices=[ip for _, ip in VECTORS] + ["10.210.0.5"], help=argparse.SUPPRESS)
    parser.add_argument("--probe", choices=[ip for _, ip in VECTORS] + ["10.210.0.5", *BENIGN_IPS], help=argparse.SUPPRESS)
    parser.add_argument("--warmup", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--work-dir", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.probe or args.attack:
        links = json.loads(command(["ip", "-j", "link", "show"]).stdout)
        if {link["ifname"] for link in links} != {"lo", "veth-peer"}:
            parser.error("Internal traffic commands require the private attacker namespace")
    if args.probe:
        try:
            with socket.socket() as sock:
                sock.settimeout(0.2)
                sock.bind((args.probe, 0))
                sock.connect((TARGET, 80 if args.warmup else 18080))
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
        run_attack_tool(args.attack, args.source, args.work_dir)
        return
    if not 1 <= args.trials <= 20:
        parser.error("--trials must be between 1 and 20")
    if not 3 <= args.scenario_seconds <= 30:
        parser.error("--scenario-seconds must be between 3 and 30")
    interfaces = json.loads(command(["ip", "-j", "link", "show"]).stdout)
    if (not args.parent_netns or os.readlink("/proc/self/ns/net") == args.parent_netns
            or {link["ifname"] for link in interfaces} != {"lo"}):
        parser.error("Run scripts/netns_real_tools_benchmark.sh: a fresh private network namespace is required")

    os.chdir(ROOT)
    (ROOT / "runtime").mkdir(exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    report = {
        "schema_version": 1,
        "status": "error",
        "mode": "model_only" if args.no_burst_rules else "hybrid_ml_plus_burst_rules",
        "trials_requested": args.trials,
        "trials": [],
        "summary": {},
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "source_hashes": {
            str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (SCRIPT, ROOT / "scripts/netns_real_tools_benchmark.sh",
                         ROOT / "ml_engine/models/unified_v1/inference_bundle.pkl")
        },
        "policy": {"confidence": 0.90, "min_flows": 3, "window_seconds": 60,
                   "termination_grace": 0.1, "burst_rules": not args.no_burst_rules},
    }
    with tempfile.TemporaryDirectory(prefix="securenet-realtools-", dir=ROOT / "runtime") as directory:
        lab = RealToolsLab(Path(directory), no_burst_rules=args.no_burst_rules, save_pcaps=args.save_pcaps)
        try:
            lab.setup()
            for trial_idx in range(1, args.trials + 1):
                trial = lab.run_trial(trial_idx, args.scenario_seconds)
                report["trials"].append(trial)
                print(json.dumps({"trial": trial_idx, "summary": {k: v["status"] for k, v in trial["scenarios"].items()},
                                  "false_blocks": trial["benign_exposure"]["false_blocked_ips"]}), flush=True)
            report["recovery"] = lab.watchdog()
            report["summary"] = summarize_trials(report["trials"])
            all_mitigated = all(
                s["status"] == "mitigated"
                for t in report["trials"]
                for s in t["scenarios"].values()
            )
            no_false_blocks = report["summary"]["benign_exposure"]["false_blocked_source_trials"] == 0
            report["status"] = "ok" if (all_mitigated and no_false_blocks) else "completed_with_gaps"
        except (Exception, KeyboardInterrupt) as exc:
            report["error"] = f"{type(exc).__name__}: {exc}"
            for name in ("sensor", "restarted-sensor", "helper", "api"):
                path = lab.work / (name + ".log")
                if path.exists():
                    print(f"{name}: {path.read_text()[-2000:]}", file=sys.stderr)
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
