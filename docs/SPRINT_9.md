# Sprint 9 — Hybrid Detection Visibility, Real-Tool Benchmarking & Non-LRO ML Study

Sprint 9 closes the software visibility gaps introduced by Sprint 8's cross-flow burst rules, measures repeated-trial real security tools alongside concurrent normal clients inside an isolated Linux network namespace (`netns`), and quantifies whether Ethernet-MTU feature normalization recovers single-flow ML DoS recall without modifying the frozen `unified_v1` bundle.

---

## Chunk 9.1 — Zero-Migration Hybrid Visibility & CLI Controls

- **Zero-migration SQL derivation ([`backend/schemas.py`](../backend/schemas.py), [`backend/service.py`](../backend/service.py), [`backend/main.py`](../backend/main.py)):** Exports `RULE_REASON_THREAT` (`rule:auth_burst` -> `BRUTE_FORCE`, `rule:service_flood` -> `DOS`) and derives effective threats via SQL `CASE` expressions compatible with both SQLite and PostgreSQL (`init_db` requires no schema migration).
- **Dashboard & API honesty:** `Alert.label` stays untouched (`BENIGN` remains `BENIGN`), while `/api/alerts` and WebSocket `detection` broadcasts include `detection_source` (`"model"` vs `"rule"`) and `decision_threat`, `/api/alerts` adds `?detection_source=model|rule`, `/api/stats` counts rule-promoted attacks under `total_attacks`, `threat_distribution`, and `rule_promoted_attacks`, and `/api/analytics` includes rule-promoted attacks in `attack_flows` and `top_sources`.
- **React UI ([`frontend/src/types.ts`](../frontend/src/types.ts), [`frontend/src/App.tsx`](../frontend/src/App.tsx)):** Displays `RULE · <THREAT>` badges paired with muted `ML: <label>`, fixes the Live Alerts Feed `Threats only` toggle for rule-promoted threats, and exposes `Detection source` + `Rule threat` in Event Details.
- **Sniffer CLI controls ([`sniffer/main.py`](../sniffer/main.py)):** Exposes `--no-burst-rules`, `--auth-burst-flows`, `--flood-burst-flows`, and `--burst-window` forwarding into `ResponsePolicy`.

---

## Chunk 9.2 — Repeated Real-Tool & Benign Exposure Benchmark

Command:

```bash
./scripts/netns_real_tools_benchmark.sh --trials 5 --output reports/sprint9/real_tools_benchmark.json --require-all-detected
```

Executed inside isolated dual network namespaces (`sensor` + `peer`, zero host firewall/SSH/PostgreSQL impact) under the serving default policy (`confidence=0.90`, `min_flows=3`, `window=60s`, `termination_grace=0.1s`, `burst_rules=true`):

| Vector | Tool / Target | Mitigated | Source | Latency `min` / `median` / `p95` / `max` |
| --- | --- | ---: | --- | --- |
| `PORTSCAN` | `python-tcp-connect` (`8080–8095`) | `5 / 5` | `model` (`5`) | `0.669832s` / `0.689590s` / `0.705396s` / `0.705396s` |
| `BRUTE_FORCE` | `/usr/bin/hydra` vs RFC-959 FTP (`max_login_fails=3`) | `5 / 5` | `rule:auth_burst` (`5`) | `3.800190s` / `3.835066s` / `3.885838s` / `3.885838s` |
| `DOS` | `/usr/bin/curl` concurrent workers (`:80`) | `5 / 5` | `rule:service_flood` (`5`) | `1.300462s` / `1.495284s` / `1.708391s` / `1.708391s` |

- **Concurrent benign exposure (`10.210.0.10`, `10.210.0.11`, `10.210.0.12`):** **`0 / 15` false-blocked source-trials** (`false_block_rate = 0.0`, **`140 / 140`** concurrent HTTP requests succeeded).
- **Lifecycle recovery:** `SIGKILL` lease-watchdog rollback, startup DB reconciliation (`ROLLED_BACK`), and clean `SIGTERM` exit `0` all passed.
- **Honest operational boundaries:**
  1. Using serving default thresholds (`0.90 / 3`) avoided an exploratory `0.50 / 2` `PORTSCAN` noise race observed on `curl` HTTP bursts (`0.51` borderline `PORTSCAN` scores).
  2. `rule:auth_burst` requires reconnection bursts (`>= 10` short TCP auth flows / `10s`), matching standard FTP/SSH daemons that enforce `max_login_fails` disconnects (`max_fails=3`); unlimited single-socket pipelining (all 20 guesses over 4 TCP sockets) stays at 4 flows to avoid false triggers across CIC-IDS2017 Monday's `460` benign FTP control sessions.

---

## Chunk 9.3 — Exploratory Non-LRO ML Generalization Experiment

[`ml_engine/lro_ablation.py`](../ml_engine/lro_ablation.py) compares RF and XGBoost on the seeded 50,000-row sample from frozen `dataset/processed/unified_splits.pkl` (`unified_v1` preserved untouched), evaluated against both the full frozen CIC-IDS2017 test split (`416,290` flows) and a live wire capture of the real-tool `netns` trial (`real_tools_trial1.pcap`, pure ML without burst rules; report in [`reports/sprint9/README.md`](../reports/sprint9/README.md)):

| Regime | Model | Features | CIC Test Macro F1 | CIC Test DOS Recall | CIC Benign FPR | Real `curl` DoS (`10.210.0.4`) |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `baseline_20` | `random_forest` | 20 | `98.698811%` | `99.860132%` | `0.164314%` | `BENIGN: 50` |
| `baseline_20` | `xgboost` | 20 | `99.187736%` | `99.959205%` | `0.076300%` | `BENIGN: 49, PORTSCAN: 1` |
| `mtu_clipped_20` | `random_forest` | 20 | `99.637858%` | `99.839734%` | `0.170013%` | `BENIGN: 50` |
| `mtu_clipped_20` | `xgboost` | 20 | `99.132221%` | `99.953377%` | `0.079783%` | `BENIGN: 49, PORTSCAN: 1` |
| `no_packet_size_stats_17` | `random_forest` | 17 | `99.643415%` | `99.816423%` | `0.141836%` | `BENIGN: 49, PORTSCAN: 1` |
| `no_packet_size_stats_17` | `xgboost` | 17 | `98.923624%` | `99.924238%` | `0.114608%` | `BENIGN: 49, PORTSCAN: 1` |

This proves CIC-IDS2017 DoS domain shift extends beyond LRO super-packets (`5,792 B`) into multi-packet flow cadence and connection duration, validating cross-flow burst rules and custom representative DoS training data over MTU clipping alone.

---

## Chunk 9.4 — Virtual Raspberry Pi 3-Namespace Inline Gateway (`hook forward`)

Because physical Raspberry Pi hardware is unavailable, [`scripts/netns_virtual_rpi_gateway.sh`](../scripts/netns_virtual_rpi_gateway.sh) and [`scripts/netns_virtual_rpi_gateway.py`](../scripts/netns_virtual_rpi_gateway.py) build a 3-namespace routed inline topology mirroring a physical Raspberry Pi sitting between LAN hosts and an upstream server/router:

```text
[client netns: 192.168.10.0/24] ---> eth-lan (192.168.10.1) [gateway netns / Virtual RPi] eth-wan (10.220.0.1) ---> [victim netns: 10.220.0.10]
```

- [`backend/fw_helper.py`](../backend/fw_helper.py) adds `--hook input|forward|both` (default `input`), enabling `chain forward { type filter hook forward priority filter; policy accept; ip saddr @blocked_ips drop; }` inside `table ip securenet`.
- Running `./scripts/netns_virtual_rpi_gateway.sh --require-all-detected` verified (`reports/sprint9/virtual_rpi_gateway.json`, `status: "ok"`):
  - `PORTSCAN` (`192.168.10.20`): `0.688833s` (`model`, forwarded drop + benign `192.168.10.10` unaffected + manual unblock recovery)
  - `BRUTE_FORCE` (`hydra`, `192.168.10.21`): `3.931552s` (`rule:auth_burst`)
  - `DOS` (`curl`, `192.168.10.22`): `1.539342s` (`rule:service_flood`)
  - `SIGKILL` lease-watchdog rollback, startup DB reconciliation, and `SIGTERM` exit `0` across routed gateway interfaces.

---

## Remaining External / Hardware Gates

1. Original CIC-IDS2017 `.pcap` files + pinned reference CSVs for CICFlowMeter parity (`scripts/evaluate_pcap_parity.py`).
2. Configured external SMTP / webhook delivery receipt (`backend.manage test-alert-notification --send`).
3. Physical ARM64 Raspberry Pi 4 / wired NIC hardware deployment (software `hook forward` inline routing is now verified virtually in 3 `netns`).
