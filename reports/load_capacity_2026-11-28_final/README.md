# SecureNet AI load-capacity measurements

Executed on 28 November 2026 using the unchanged serving model and default detection thresholds. The workload was short HTTP/1.0 requests over fresh TCP connections through the private gateway lab. All clients, server, capture, inference, API, and databases shared this host.

## Verified operating point

**20 new HTTP connections per second, spread across 20 load clients, passed a 120-second enforced run.** All 2,400 requests succeeded and all 2,400 flows were captured and stored. No normal client was blocked. Kernel receive drops after binding, Python capture-queue drops, response-queue drops, dead letters, and final outbox backlog were zero. All three concurrent bounded attack scenarios were mitigated and manually recovered.

At this point the sensor used 44.2% of one CPU core on average and peaked at 260.6 MiB RSS. The p95 capture-availability-to-model-event delay was 0.269 seconds. The p95 capture-availability-to-database-creation delay was 0.423 seconds. These timestamps exclude browser rendering and polling.

## Results

Counts below distinguish captured model events, final database rows, and retained outbox events. Event IDs reconcile against the union of stored and queued events. One 80/s pending retry overlaps a committed event. The failed 40/s delivery run retained its backlog durably. Packet-loss cases at 80/s also lost flow visibility.

| Stage | Mode | Offered connections/s | Seconds | HTTP successes | Captured load flows | Stored finally | Pending | Python packet drops | Kernel drops after bind |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| enforced-5clients-1rps | enforced | 5 | 20 | 100/100 | 100 | 100 | 0 | 0 | unmeasured |
| enforced-10clients-1rps | enforced | 10 | 20 | 200/200 | 200 | 200 | 0 | 0 | unmeasured |
| enforced-20clients-1rps | enforced | 20 | 20 | 400/400 | 400 | 400 | 0 | 0 | unmeasured |
| enforced-40clients-1rps | enforced | 40 | 20 | 800/800 | 800 | 800 | 0 | 0 | unmeasured |
| dry-run-20clients-2rps | dry-run | 40 | 20 | 800/800 | 800 | 607 | 193 | 0 | unmeasured |
| repeat-40rps | dry-run | 40 | 20 | 800/800 | 800 | 800 | 0 | 0 | 0 |
| enforced-40clients-2rps | enforced | 80 | 20 | 1600/1600 | 1296 | 1296 | 0 | 3265 | unmeasured |
| overload-80rps | dry-run | 80 | 20 | 1600/1600 | 1144 | 579 | 566 | 423 | 0 |
| sustained-20rps | enforced | 20 | 120 | 2400/2400 | 2400 | 2400 | 0 | 0 | 0 |
| busy-normal-client | enforced | 5 | 20 | 34/100 | 34 | 34 | 0 | 0 | 0 |

**40/s was inconsistent.** Enforced and instrumented dry-run short trials passed, while another dry-run trial captured all 800 load flows and left 193 pending in its durable outbox after shutdown. That result demonstrates delayed database visibility under load. The sustained verified rate in this report is 20/s.

**80/s exceeded the measured operating envelope.** In the enforced case the capture queue dropped 3,265 packets, flow coverage fell, and the concurrent attack check timed out. The instrumented dry-run repeat also dropped capture-queue packets. HTTP response success alone therefore does not establish detection coverage.

![Observed load results](capacity.png)

## Busy legitimate client false block

One normal client at five new connections per second was blocked by `rule:service_flood` after the rule reached 30 flows in its window. The model labelled all 34 recorded load flows BENIGN, while the rule promoted the source to DOS. Only 34/100 requests succeeded. The two reserved benign clients and bounded attacker tests were separate from this load source. This is a policy false positive for the tested normal workload and is independent of aggregate CPU capacity.

## Method and interpretation

- Host CPU was AMD Ryzen 5 7430U with Radeon Graphics, with 12 logical CPUs, running Python 3.14.10. Other host applications and storage activity were present.
- The enforced sweep used 5, 10, 20, and 40 separate load-client namespaces, followed by a higher request rate. Five additional client namespaces and a server namespace provide the original benign/control and attacker scenarios.
- Passing requires at least 99% HTTP success and stored-flow coverage, no observed queue drops, drained delivery, a healthy response worker, and clean shutdown. Enforced stages also require zero normal-client block records and successful attack checks. Later instrumented stages additionally require zero kernel drops after binding.
- Scapy socket statistics initially include an unbound/minimum-buffer setup window. Instrumented stages reset statistics after binding/configuration and preserve those startup counts separately. The earlier soak file retains its original broader counter and status. The corrected sustained repeat is the basis of the operating-point claim.
- The observed socket receive buffer was 8 MiB. Capture settings, model bytes, rule thresholds, and application behavior were preserved. Linux reports the doubled socket buffer value.
- Resource guards stop on less than 1 GiB available RAM, more than 2 GiB summed lab RSS, or more than 1 GiB sensor RSS. No final measurement hit these guards.
- These measurements use short cleartext HTTP flows to one server. They establish a tested operating point on this shared laptop. Router bandwidth in Mbps, TLS workloads, long-lived connections, physical Raspberry Pi performance, and sustained loads above the tested point need separate measurements.

## Reproduce

Run from the repository root on Linux. The harness creates fresh private namespaces for every stage, uses fixed private targets, and saves results in a new timestamped directory.

```bash
.venv/bin/python -m scripts.netns_load_benchmark --seconds 20
```

For the sustained check, create a fresh directory and invoke the guarded stage inside a fresh namespace.

```bash
load_report_dir="reports/load-soak-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir "$load_report_dir"
load_parent_netns="$(readlink /proc/self/ns/net)"
unshare --user --map-root-user --net .venv/bin/python -m scripts.netns_load_benchmark \
  --stage --profile enforced --clients 20 --rate 1 --seconds 120 \
  --output-dir "$load_report_dir" --parent-netns "$load_parent_netns"
```

## Evidence

- [Analysis and final source hashes](analysis.json)
- [CSV measurements](stages.csv)
- [Sustained 20/s result](sustained-20rps/result.json)
- [Busy normal client result](busy-normal-client/result.json)
- [Instrumented 40/s repeat](repeat-40rps/result.json)
- [Instrumented 80/s overload](overload-80rps/result.json)
- Per-stage `resources.json`, `socket-statistics.json`, client results, SQLite databases, outboxes, and audit logs remain available locally.

Four benchmark regression tests passed. They cover percentile arithmetic, host-network refusal, timing calculations, and socket statistics reset/close accounting. Initial harness setup failures were retained in the earlier `load_capacity_2026-11-28` and `load_capacity_2026-11-28_verified` directories and excluded from operating-point conclusions.
