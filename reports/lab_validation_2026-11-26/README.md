# Fresh lab validation and demo evidence

Executed against the repaired working tree on 26 November 2026. These runs use fixed private targets in fresh Linux network namespaces, real capture and saved-model inference, temporary API databases, and real nftables enforcement.

| Scenario | Hybrid mitigated | Detection source | Median observed latency |
| --- | --- | --- | --- |
| PORTSCAN | 5/5 | model | 0.589 s |
| BRUTE_FORCE | 5/5 | rule | 3.709 s |
| DOS | 5/5 | rule | 1.358 s |

All 136/136 concurrent benign HTTP requests succeeded. Observed benign false blocks were 0/15 source trials. Each hybrid scenario verified baseline connectivity, kernel-set membership, failed TCP and ICMP probes, and restored traffic after exact-block manual unblock.

The [three-namespace gateway run](gateway.json) mitigated all three scenarios, verified forwarded traffic loss, kept its benign client reachable, and restored traffic after unblock. All three runs verified sensor-crash watchdog rollback, startup database reconciliation, and clean SIGTERM shutdown.

## Model limitations

The [one-trial model-only run](model-only.json) returned strict exit 2 and recorded PORTSCAN as mitigated, BRUTE_FORCE as missed, and DOS as missed. The five-trial hybrid run used auth-burst rules for brute force and service-flood rules for DoS. Its raw ML labels for those flows included PORTSCAN and BENIGN. These observations explain why detection source must be visible during the demonstration.

## Reproduce and inspect

- Follow [the live demonstration commands](../../docs/DEMO_RUNBOOK.md#6-repeatable-live-verification-and-examiner-demonstration). Use a new output directory for each rehearsal.
- Open [hybrid.json](hybrid.json) to inspect every scenario, raw prediction counts, decision reasons, connectivity checks, timings, and recovery results.
- Open `pcaps/real_tools_trial1.pcap` in Wireshark. This capture contains 1,279 packet records from the first hybrid trial. PCAPs and terminal logs are ignored by Git and remain available locally.
- [verification.json](verification.json) records exit codes, the Git revision, and SHA-256 hashes of the tested source files, model bundle, reports, and packet capture. The working tree includes uncommitted repairs.

## Limits for the demonstration

These bounded trials establish behavior for the tested topology, services, traffic, and thresholds. Low-rate and distributed traffic, diverse legitimate workloads, sustained saturation, physical hardware, original-capture feature parity, and independent datasets need further measurements. The observed latency includes polling and probe timeout.

The automated enforcement labs expose their APIs inside private namespaces. An interactive browser presentation of those live runs needs a browser connection into that namespace. The existing browser walkthrough uses offline replay against the configured application database.

Changes in this task add this evidence directory and extend the demonstration runbook. Existing reports remain available for comparison.
