# SecureNet AI — Demonstration Runbook

This runbook provides reproducible, single-command and step-by-step workflows for demonstrating SecureNet AI in **default dry-run mode** and in an **isolated Linux network-namespace (`netns`) enforcement lab**.

---

## 1. Safety & Scope Principles

1. **Dry-run is always the default:** Running `sniffer.main --predict --respond` without `--enforce` never executes firewall commands.
2. **Privilege separation:** When `--enforce` is explicitly enabled, the unprivileged sensor communicates over a local Unix socket (`runtime/fw_helper.sock`) with [`backend/fw_helper.py`](../backend/fw_helper.py), a pure Python standard-library daemon executed via `/usr/bin/python3 -I`.
3. **Owned `nftables` table:** The helper manages only `table ip securenet` (`chain input` + expiring `set blocked_ips`) and never flushes or alters external host firewall tables.
4. **Automatic rollback & reconciliation:** On sensor shutdown or helper lease expiration, `table ip securenet` is deleted and the sensor reconciles active blocks in PostgreSQL to `ROLLED_BACK` (cancelling any pending unblock commands).
5. **Port 8000 preservation:** Local demonstration scripts default to `127.0.0.1:8010` and refuse port `8000` unless `ALLOW_PORT_8000=1` is explicitly set.

---

## 2. Prerequisites & One-Time Setup

Ensure the Python virtual environment, compiled React frontend, and private configuration files exist:

```bash
# 1. Install dependencies (if not already installed)
.venv/bin/python -m pip install -r requirements-dev.txt
npm --prefix frontend ci
npm --prefix frontend run build

# 2. Fresh installation only: choose an explicit DB URL; preserve existing config.
# Back up an existing DB before migration. PostgreSQL remains the main application DB.
.venv/bin/python -m backend.manage init-config --database-url '<your explicit PostgreSQL URL>'
.venv/bin/python -m backend.manage export-sensor-config --output runtime/sensor.env
.venv/bin/python -m backend.manage migrate
```

> **Note:** Never print or commit `backend/.env`, `runtime/sensor.env`, or `runtime/admin-login.txt`.

---

## 3. Workflow A — Default Dry-Run SOC Dashboard Demo

Start the FastAPI backend (if not already running on `127.0.0.1:8010`) and replay the synthetic portscan PCAP with a 300-second sensor linger window so manual unblock requests from the React UI are acknowledged live:

```bash
./scripts/demo_up.sh [OPTIONS]
# Options: --mode dry-run|live-dry-run|enforced, -r/--pcap PATH, -i/--iface IFACE,
#          --protect CIDR, --helper-socket PATH, --allow-unprotected-lab, --linger-seconds N
```

What `./scripts/demo_up.sh` does:

1. Parses and validates demo mode/capture arguments up front (failing with exit status `2` on invalid combinations).
2. Verifies `backend/.env`, `frontend/dist/index.html`, and `runtime/sensor.env` (`0600`), then runs `.venv/bin/python -m backend.manage migrate`.
3. Starts or reuses `uvicorn backend.main:app` on `http://127.0.0.1:8010` (`--no-access-log --log-level warning`).
4. Generates `runtime/response_demo_offline.pcap` (if using the default offline replay and missing) via [`scripts/create_response_demo.py`](../scripts/create_response_demo.py).
5. Launches `sniffer.main` with `--linger-seconds 300` (default) and verifies sensor readiness; if startup fails, prints the trailing sensor log, stops any backend it started, removes PID files, and exits `1`.

### Interactive UI Walkthrough

1. Open `http://127.0.0.1:8010` and sign in with your administrator account.
2. Observe **Total Events**, **Threats Detected**, **Simulated Blocks (`1`)**, and the live **Alerts Feed**.
3. Click **Inspect event** on any `PORTSCAN` row to verify the 20 flow features, model SHA-256 provenance, and capture/observation timestamps.
4. Open **Blocked IPs** (`Response` view), verify the `ACTIVE` simulated block (`dry_run`), and click **Request unblock**.
5. Within ~1 second, the lingering sensor polls `/api/sensor/commands`, acknowledges the unblock, and transitions the record to the **Unblocked** tab.

### Clean Teardown & Outbox Verification

```bash
./scripts/demo_down.sh
```

`./scripts/demo_down.sh` sends `SIGTERM` to the lingering sensor (triggering orderly `sniffer.main` shutdown drain/reconciliation with exit status `0`), prints the durable outbox status (`{"pending": 0, "failed": 0}`), and stops the demo API process if `demo_up.sh` started it.

---

## 4. Workflow B — Isolated Network-Namespace (`netns`) Enforcement Demo

To verify real kernel `nftables` packet drops, manual unblock recovery, and crash lease-rollback recovery without touching the host's default network namespace:

```bash
./scripts/netns_lab_demo.sh
```

What [`scripts/netns_lab_demo.sh`](../scripts/netns_lab_demo.sh) does:

1. Creates two separate Linux network namespaces (`sensor` and `attacker`) linked by a `veth` pair (`veth-sensor` `10.200.0.1/24` in the sensor namespace ↔ `veth-attk` `10.200.0.2/24` in the attacker namespace).
2. Starts an isolated SQLite FastAPI backend, `/usr/bin/python3 -I backend/fw_helper.py` (`--protect 10.200.0.1/32 --lease-seconds 5`), and live `.venv/bin/python -m sniffer.main -i veth-sensor --predict --respond --enforce`.
3. Verifies baseline TCP and ICMP reachability from attacker (`10.200.0.2`) to sensor (`10.200.0.1`), then sends a live TCP SYN portscan (`8081..8083`), confirms `PORTSCAN` classification and kernel packet drops (`TCP` and `ICMP` blocked), and proves `POST /api/firewall/unblock/10.200.0.2` restores connectivity.
4. Triggers a second live block, sends `SIGKILL` to the sensor process, proves the helper lease watchdog deletes `table ip securenet` and restores connectivity, then restarts the sensor briefly and sends `SIGTERM` to verify startup database reconciliation (`ROLLED_BACK`) and clean exit (`0`).

---

## 5. Troubleshooting & Operational Recovery

For the three-vector live diagnostic, notification settings and defense slides,
see [Sprint 7](SPRINT_7.md) and the [FYP defense dossier](FYP_DEFENSE.md).

- **Inspect or retry durable outbox messages (while sensor is stopped):**
  ```bash
  .venv/bin/python -m backend.outbox status runtime/demo_alerts.outbox.sqlite3
  .venv/bin/python -m backend.outbox retry runtime/demo_alerts.outbox.sqlite3
  ```
- **Stale PID files:** `./scripts/demo_up.sh` automatically cleans up stale PID files if the recorded process is no longer alive, or instructs you to run `./scripts/demo_down.sh` if a demo process is still active.

## 6. Repeatable live verification and examiner demonstration

Run these commands from the repository root on Linux. Required utilities are
`nft`, `ip`, `ping`, `nsenter`, `unshare`, `readlink`, `curl`, and `hydra`.
`tcpdump` enables the optional packet recording below. The wrappers enter fresh
network namespaces and the Python harnesses check the namespace and interfaces
before generating traffic. Targets are fixed private lab services. Each run uses
a temporary database and credentials and tears down its processes.

Create a fresh results directory for each rehearsal so earlier evidence is retained.

```bash
lab_report_dir="reports/lab-check-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$lab_report_dir"

./scripts/netns_real_tools_benchmark.sh \
  --trials 5 --require-all-detected \
  --output "$lab_report_dir/hybrid.json" \
  --save-pcaps "$lab_report_dir/pcaps"

./scripts/netns_virtual_rpi_gateway.sh \
  --require-all-detected \
  --output "$lab_report_dir/gateway.json"
```

The repeated benchmark exercises port scans, failed FTP logins, and concurrent
HTTP traffic, with normal HTTP clients running alongside them. Read each scenario's
raw predictions, decision source, packet-drop verification, and unblock result in
the JSON. A passing summary requires all scenarios to be mitigated and zero
observed benign false blocks. Check HTTP request success counts separately.
Both labs also verify crash watchdog recovery, startup database reconciliation,
and a clean sensor shutdown.

The gateway demonstration routes traffic through three Linux network namespaces.

```text
Attack client and normal client -> SecureNet inline gateway -> Lab server
                                  capture and forward hook
```

The gateway must be on the traffic path for its forwarding rule to affect the
client-to-server connection. On a physical setup, place the sensor on the gateway
or provide a capture feed, and place the enforcement device on the protected path.

For an explicit check of model limitations, run one additional trial with burst
rules disabled.

```bash
./scripts/netns_real_tools_benchmark.sh \
  --trials 1 --no-burst-rules --require-all-detected \
  --output "$lab_report_dir/model-only.json"
```

If an attack is missed or misclassified, strict acceptance returns exit 2 and the
JSON records the gap. Infrastructure errors return exit 1. Preserve these outcomes
in the demo evidence. Compare raw ML predictions with the hybrid run's rule reasons.

For an examiner, show baseline access, then one scenario at a time, the decision
and its source, verified traffic loss, continued normal access, and manual recovery.
Finish with the watchdog recovery result and the full repeated-run summary.
Packet recordings can be opened in Wireshark to inspect the first trial.
The packet recording currently covers the first benchmark trial only.

Workflow A provides the browser dashboard walkthrough using offline replay and
writes demonstration events to the configured application database. These automated
enforcement labs use their own private APIs and terminal reports. Section 7 provides
the host-local browser connection and pauses for an interactive live presentation.

Additional realism needs separate experiments covering low-rate or distributed
activity, different protocols and server behavior, representative normal workloads,
queue overflow, sustained throughput, and physical gateway hardware. Record misses,
false blocks, packet loss, recovery, and resource use for each experiment.

## 7. Interactive professor presentation

Build the frontend if needed, then run the presentation from your own terminal.

```bash
npm --prefix frontend run build
./scripts/demo_live.sh
```

Open `http://127.0.0.1:8011`. The terminal prints the selected session directory
and its private `login.txt`. The default command reopens the same session, including
its database, audit files, process logs, and credentials. On the first upgrade from
the old disposable demo, it selects the most recently modified earlier session
with a database and login file. Subsequent launches follow `runtime/live-demo-current.json`.
Use `--state-dir runtime/live-demo-OLDER` to reopen a specific earlier session.
Use `--new-session` to create and select a separate history while retaining older files.

The presentation creates a 7-namespace inline router bridge (`br-lan` `192.168.10.1/24`
connecting 5 separate host namespaces: `benign-1` `.10`, `benign-2` `.11`, `lab-scan` `.20`,
`lab-brute` `.21`, `lab-dos` `.22`, routed via `eth-wan` to `victim` `10.220.0.10`) and
relays HTTP and WebSocket connections to the host's loopback port. Normal HTTP requests
from both benign LAN hosts run continuously throughout the session.

Use these terminal commands while projecting the dashboard.

| Command    | What to show                                                                                                                                                      |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `status`   | Current event totals, active blocks, normal TCP access (`benign-1` & `benign-2`), and the real nftables table.                                                    |
| `scan`     | Dedicated `lab-scan` (`192.168.10.20`) port scan, ML detection, and enforced forward block.                                                                       |
| `brute`    | Dedicated `lab-brute` (`192.168.10.21`) FTP `hydra` attack and `rule:auth_burst` block.                                                                           |
| `dos`      | Dedicated `lab-dos` (`192.168.10.22`) concurrent HTTP flood and `rule:service_flood` block.                                                                       |
| `all`      | **Concurrent multi-client test:** `lab-scan`, `lab-brute`, and `lab-dos` attack all at once while `benign-1` and `benign-2` run normal HTTP probes. Inspect the measured success and failure counts. |
| `recovery` | Sensor crash, watchdog recovery, startup reconciliation, and clean shutdown. This ends the session.                                                               |
| `quit`     | Clean teardown while retaining persistent logs and SQLite history for the next start.                                                                             |

After each scenario blocks its source, the terminal pauses. Open **Response** and
show the attacker IP with mode `enforced`. Click **Request unblock**, open the
**Unblocked** tab, and wait for acknowledgement. Then press Enter in the terminal.
The lab verifies restored traffic. Pressing Enter without using the UI asks the lab
to request unblock through its API. Blocks expire after 15 minutes, and the
presentation namespaces have a one-hour lifetime.

For `all`, the lab pauses with three attacker sources blocked. After each UI
unblock, return to the **Active** tab to select the next source. When all three
acknowledgements have arrived, press Enter in the terminal.

Use a second terminal to show evidence as it arrives. Substitute the directory
printed by the presentation.

```bash
tail -f runtime/live-demo-SESSION/alerts.jsonl
tail -f runtime/live-demo-SESSION/normal-traffic.jsonl
tail -f runtime/live-demo-SESSION/notifications.jsonl
```

Run each `tail` separately or in separate terminal panes. The first file contains
real model events, response decisions, firewall actions, and lifecycle records.
The second records successful or failed normal HTTP probes. The third is written
by a local webhook receiver after the notifier makes an actual HTTP delivery.
Notification cooldown and quota limits apply, including the 10-minute per-IP
cooldown. A local receipt demonstrates the webhook path. External email or remote
webhook receipt needs a separately configured receiver.

The session directory retains `lab.sqlite3`, the durable outbox, raw audit records,
notification receipts, checks, and scenario results after teardown. Reload the
dashboard during the presentation to show persisted events. Use screenshots from
the rehearsal as a fallback, with their recorded session identified.

If port 8011 is occupied, choose another loopback port with
`./scripts/demo_live.sh --port 8012`. Ctrl+C requests teardown. Before presenting,
rehearse `scan`, `brute`, `dos`, and `recovery` once and inspect every result.

## 8. Network coverage and larger tests

The capture interface determines which devices are visible. The gateway lab
captures IPv4 traffic on `br-lan` across the five separate LAN client namespaces.
Flows are grouped by source, destination, protocol, and ports. The sensor can
therefore process multiple clients through one interface.

```text
Scan client -----+
Brute client ----+
DoS client ------+-- LAN bridge -- SecureNet gateway -- Server
Normal client 1 -+
Normal client 2 -+
```

For an owned physical network, routed traffic must traverse the Linux gateway
where enforcement runs. Capture on the LAN side retains individual client
addresses before outbound NAT. Monitoring an ordinary laptop interface sees
traffic delivered to that interface. Same-subnet traffic switched directly
between other devices needs a capture feed from a mirrored switch port, a TAP,
or a suitably placed bridge. A copied capture feed supplies visibility, while
blocking still requires control of the forwarding device.

Current feature extraction supports unfragmented IPv4 flows. IPv6, fragmented
traffic, and encrypted application contents require additional handling. The
dashboard stores flow detections and response records. Full packet retention
requires a separately enabled packet recorder.

The `all` command tests three simultaneous attack sources and two normal clients.
It records per-source decisions, verified forwarding loss, manual recovery, and
both normal clients' HTTP success and failure counts. This is a bounded concurrency
test. Establishing a larger-network capacity requires controlled measurements of
packets and flows per second, processing delay, capture drops, active-flow memory,
outbox backlog, false blocks, and normal service availability at increasing loads.
The active flow table currently relies on timeouts and still needs a separate
capacity evaluation. Keep these larger tests within the private lab.
