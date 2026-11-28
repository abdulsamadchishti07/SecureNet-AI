# SecureNet AI load-test summary

Test date 28 November 2026 (`AMD Ryzen 5 7430U`, 12 logical CPUs, Python `3.14.10`, unchanged `unified_v1` model).

After replacing per-packet Scapy dissection, single-flow RF calls, per-request HTTP connections, and the `10s` HTTP flood window with direct raw `L2listen` frame parsing, micro-batched `predict_batch()` inference, WAL SQLite + keep-alive batch ingestion (`/api/alerts/ingest-batch`), and a `3.0s` flood burst window, the **100-client enforced operating point scaled 25× from `20 conn/s` to `~500 conn/s` (`5,017 pps`)** with zero drops and zero legitimate-client blocks.

## Before vs After Capacity Comparison

| Stage / Configuration | Offered Load | Duration | Requests & Stored Flows | Packet Rate | Sensor CPU (1 core) | p95 Delay | Benign False Blocks | Simultaneous Attacks Under Load |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Baseline (20 clients × 1/s) | 20 conn/s | 120s | 2,400 / 2,400 (100%) | — | 44.2% (260.6 MiB RSS) | 0.269s | 0 | Mitigated (3/3) |
| Baseline overload (40 clients × 2/s) | 80 conn/s | 20s | 1,600 OK / 1,296 stored | — | Saturated (3,265 drops) | — | 0 | Timed out |
| Baseline busy client (1 client × 5/s) | 5 conn/s | 20s | 34 / 100 OK (Blocked) | — | — | — | **1 (false DOS)** | — |
| **Optimized busy client (1 client × 5/s)** | **5 conn/s** | **20s** | **100 / 100 (100%)** | **115.6 pps** | **9.8% (253.0 MiB)** | **0.065s** | **0** | **Mitigated (3/3)** |
| **Optimized (100 clients × 1/s)** | **100 conn/s** | **60s** | **6,000 / 6,000 (100%)** | **1,024.0 pps** | **10.1% (260.5 MiB)** | **0.025s** | **0** | **Mitigated (3/3)** |
| **Optimized (100 clients × 2/s)** | **200 conn/s** | **20s** | **4,000 / 4,000 (100%)** | **2,053.0 pps** | **17.1% (258.3 MiB)** | **0.024s** | **0** | **Mitigated (3/3)** |
| **Optimized (100 clients × 3/s)** | **300 conn/s** | **20s** | **6,000 / 6,000 (100%)** | **3,029.4 pps** | **23.5% (261.0 MiB)** | **0.025s** | **0** | **Mitigated (3/3)** |
| **Optimized (100 clients × 5/s)** | **~493 conn/s** | **20s** | **10,000 / 10,000 (100%)** | **5,017.2 pps** | **38.4% (265.3 MiB)** | **0.038s** | **0** | **Mitigated (3/3)** |

## Key Engineering Findings

1. **Zero-drop 100-client sustained & burst capacity:** At `100` distinct client IPs and **`493.22 req/s` (`5,017.2 pps`)**, all `10,000 / 10,000` short TCP/HTTP flows were captured, scored, and stored with **`0` kernel drops**, **`0` capture-queue drops**, **`0` response-queue drops**, `0.020s` post-test drain time, and **`38.4%` single-core sensor CPU** (`22.3%` API CPU).
2. **Simultaneous enforcement resilience:** Even while processing `5,017 pps` across 100 LAN IPs, concurrent `PORTSCAN` (`1.18s`, `model`), `BRUTE_FORCE` (`3.74s`, `rule:auth_burst`), and `DOS` (`0.74s`, `rule:service_flood`) attacks were all blocked cleanly in `nftables hook forward`, while dedicated benign probes (`10/10` & `10/10`) remained uninterrupted.
3. **False-positive protection validated under stress:** Across `10,000` normal HTTP/1.0 flows at `493 conn/s`, the offline-trained ML model emitted `122` scattered single-flow `PORTSCAN` misclassifications (`1.22%`), yet **`ResponsePolicy` produced `0` false blocks** because `min_flows=3` rejected isolated misclassifications, and tightening the `rule:service_flood` window to `3.0s` stopped false-blocking `5 conn/s` legitimate clients (`100/100` requests OK vs `34/100` previously).

## Scope and Acceptance Criteria

These measurements apply to short HTTP/1.0 connections over fresh TCP sockets on the tested Linux laptop and 17-namespace gateway topology (100 client IPs across 10 bridged LAN namespaces, 5 attack/control LAN namespaces, gateway `br-lan` + `nftables`, and victim server). Maximum physical router/NIC line-rate Mbps, long-lived encrypted TLS/HTTP2 streams, and physical Raspberry Pi CPU throughput remain separate measurements.

Passing required `>=99%` HTTP success and stored-flow coverage, `0` kernel receive drops after socket bind (`SO_RCVBUF = 8 MiB`), `0` Python capture-queue and response-queue drops, drained outbox (`0` pending / `0` dead letters), `0` legitimate-client blocks, simultaneous `PORTSCAN`/`BRUTE_FORCE`/`DOS` forward-hook mitigation and manual unblock recovery, and clean sensor shutdown (`exit 0`).

## Supporting Evidence

- Optimized 100-client & busy-client runs:
  - [Busy 5 conn/s legitimate client result](../reports/load_capacity_2026-11-28_optimized/busy-normal-client/result.json)
  - [100 clients × 1 conn/s (60s sustained) result](../reports/load_capacity_2026-11-28_optimized/enforced-100clients-1rps-60s/result.json)
  - [100 clients × 2 conn/s (200 conn/s) result](../reports/load_capacity_2026-11-28_optimized/enforced-100clients-2rps-20s/result.json)
  - [100 clients × 3 conn/s (300 conn/s) result](../reports/load_capacity_2026-11-28_optimized/enforced-100clients-3rps-20s/result.json)
  - [100 clients × 5 conn/s (~500 conn/s, 5,017 pps) result](../reports/load_capacity_2026-11-28_optimized/enforced-100clients-5rps-20s/result.json)
- Baseline before-optimization evidence:
  - [Detailed baseline report and chart](../reports/load_capacity_2026-11-28_final/README.md)
  - [Baseline analysis and source hashes](../reports/load_capacity_2026-11-28_final/analysis.json)
  - [Baseline CSV measurements](../reports/load_capacity_2026-11-28_final/stages.csv)
