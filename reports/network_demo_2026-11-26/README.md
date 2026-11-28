# Multi-client gateway and persistent history verification

Validated the repaired working tree on 26 November 2026. The lab uses five separate LAN client network namespaces connected through a bridge and an inline gateway to a private server namespace. Three clients generate bounded attack scenarios and two generate normal HTTP requests. Capture covers IPv4 on the LAN bridge.

## Concurrent results

Executed two simultaneous three-source trials. Every trial verified three blocks, forwarded TCP/ICMP loss, successful normal HTTP probes, and manual unblock recovery. The second trial verified three active blocks and three separate unblock acknowledgements in the real browser.

| Trial | Scan | Brute force | DoS | Normal HTTP probes |
| --- | --- | --- | --- | --- |
| 1 | 1.585 s, model | 3.733 s, rule | 1.943 s, rule | 21/21 succeeded |
| 2 | 1.664 s, model | 3.724 s, rule | 2.024 s, rule | 21/21 succeeded |

Timings include polling and probe timeout. These bounded trials measure the tested concurrency. Large-network throughput and saturation limits need separate evaluation. The raw model predictions remain in [the scenario data](simultaneous.json).

## Restart verification

The demo automatically reopens the selected session. The initial upgrade adopted an earlier demo database and its existing login password. API pagination verified that an original legacy event ID and a pre-restart event ID remained visible. After a further restart, the browser reused its existing refresh session, reconnected its WebSocket, and displayed the three prior sources in the Unblocked tab. [Restart checks](restart.json).

After final teardown, the selected database held 872 detections from all five LAN client addresses. Detection records in the retained audit matched the database count. The durable outbox was empty. Shutdown retained the database, audit records, and process logs. Sensor crash watchdog rollback, startup reconciliation, and clean SIGTERM were verified.

## Repairs and regression coverage

- Persistent authentication state and session selection preserve history and credentials. Earlier directories can be reopened with `--state-dir`. `--new-session` selects a separate history and retains previous files.
- A session lock prevents a second launch from deleting or replacing live sockets and outbox ownership files. The lock is inherited by the isolated controller.
- Capture readiness now requires a newly recorded benign flow. Reusing an existing outbox lock file previously allowed a warmup to run before capture started.
- Normal-client probe failures contribute to the concurrent result. Process output logs append across restarts.
- Regression tests cover session reuse, old-password adoption, duplicate-session state preservation, process-log append, API refresh, relay delivery, and five interleaved clients using identical ports.
- The Python suite passed 508 tests with one installed-model opt-in check skipped. Dependency deprecation warnings remain visible.

## Present and review

Run `./scripts/demo_live.sh` and open the printed dashboard address. Enter `all` to run the three clients concurrently. Inspect the active blocks, then unblock each source in the UI, returning to the Active tab between requests. Press Enter after all acknowledgements. Use `quit` for teardown and run the same command to reopen the same history.

- [Three concurrent blocks](simultaneous-blocks.png)
- [Acknowledged unblocks](simultaneous-unblocked.png)
- [Stored history after restart](history-after-restart.png)
- [Verification and source hashes](verification.json)
- [Demo and router placement instructions](../../docs/DEMO_RUNBOOK.md#8-network-coverage-and-larger-tests)

The demo uses a separate retained SQLite database. A physical deployment needs capture and enforcement on the actual forwarding path. Same-subnet switched traffic needs a suitably placed capture feed. Current extraction supports unfragmented IPv4 flows, and full packet archives require an explicit recorder. The lab does not establish IPv6 coverage, original-capture feature parity, hardware capacity, or independent ML generalization.
