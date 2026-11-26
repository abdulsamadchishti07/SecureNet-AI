# SecureNet AI audit repairs

The ten defects in the [project audit](REPORT.md) have fixes and regression coverage in the regular Python and browser suites.

| Finding | Repair | Behavior checked |
| --- | --- | --- |
| B01 | Store one active refresh token per login in PostgreSQL or SQLite. Sign-out deletes that login's session, including a replacement issued during sign-out. Login removes expired sessions. | A fresh API instance honors rotation and sign-out. Expiry cleanup preserves live sessions. [Backend tests](../../tests/test_backend.py) |
| B02 | Rotate refresh tokens with one conditional database update. | Two API instances reaching the same user's refresh concurrently yield one success and one rejection. The winning token works. [Backend tests](../../tests/test_backend.py) |
| B03 | Cancel in-flight authentication requests and guard session and local storage writes after sign-out or a new login. | A processed refresh response released after Sign out leaves the login screen visible and storage cleared. The API rejects the rotated token. [Browser tests](../../browser_tests/test_dashboard_browser.py) |
| B04 | Hold one firewall-table ownership lock per Linux network namespace and check existing listeners before rebinding. | A duplicate helper using either the same or an alternate socket path leaves the first helper's lease and block intact. A replacement can bind after clean shutdown. [Enforcement tests](../../tests/test_enforcement.py) |
| B05 | Retry table removal up to three times at shutdown and surface persistent failure. Cleanup state is retained for a caller retry. | Injected removal failures reach the caller, and a later successful close removes the listener and releases ownership. [Enforcement tests](../../tests/test_enforcement.py) |
| B06 | Filter sensor commands by response mode before the 100-command limit. The worker skips commands for the other mode and reports command poll failure counts. | A sensor acknowledges a valid unblock queued behind 100 commands for the other mode. [Delivery tests](../../tests/test_delivery.py) |
| B07 | Preserve the original block reason while recording each detection's current threat. Check reused block metadata against the stored record when available. | Both dry-run and enforced ingestion count two detections for one IP and retain the original block. Conflicting reuse returns 409. [Enforcement tests](../../tests/test_enforcement.py) |
| B08 | Validate reasons and threats against a single rule map and use that map for alert views and aggregates. | Unknown and mismatched rules return 422. A valid rule agrees across details, filters, stats, and analytics. [Backend tests](../../tests/test_backend.py) |
| B09 | Read detection records from mixed dispatcher logs, skip recognized lifecycle records, and include the file and line in parse errors. | Current and legacy inputs yield the expected detections in order. A malformed detection identifies its exact line. [Calibration tests](../../tests/test_rules_calibration.py) |
| B10 | Cap the live capture queue at 4,096 packets. When full, drop incoming packets without blocking Scapy and warn with the cumulative drop count and queue lag. | An over-capacity producer completes while the consumer is idle. The queue drains in order and accepts new packets once space is available. [Sniffer tests](../../tests/test_sniffer.py) |

## Test assertion fixes

- T01 now compares each candidate model's saved validation confusion matrix against predictions on the reserved validation rows. Substituting held-out test rows made the new test fail.
- T02 now checks accuracy, benign false-positive rate, macro F1, and the confusion matrix against hand-counted results. Hardcoding accuracy made the new test fail.
- T06 now waits for a rejected refresh response before checking the expired-session screen. The full browser suite and a second targeted run passed.
- The audit already demonstrated meaningful failures for T03, T04, and T05. The concurrent rotation and helper lifecycle regressions extend that coverage.

## Verification

| Check | Result |
| --- | --- |
| `.venv/bin/python -m pytest -q tests/ --tb=short` | 500 passed, 1 opt-in test skipped. Dependency deprecation warnings remain visible. |
| `.venv/bin/python -m pytest -q browser_tests/ --tb=short` | 12 passed against the rebuilt dashboard. Both auth browser regressions also passed on a repeat run. |
| Installed inference bundle check with `SECURENET_VERIFY_INSTALLED_MODELS=1` | 1 passed. |
| `npm --prefix frontend run format:check` and `npm --prefix frontend run build` | Passed, including TypeScript checking. |
| Private PostgreSQL over a Unix socket | Applying the migration twice preserved the existing account. Concurrent rotation yielded one 200 and one 401. Logout remained effective after restart. |
| Isolated Linux network namespace | A real nftables table held a documentation IP. A duplicate helper on a second socket was rejected and shutdown removed the table. |
| `docker compose config --quiet` and `git diff --check` | Passed. |

## Operational behavior

- Verification used temporary databases and an isolated network namespace. The running deployment and its configured database were outside this repair.
- Existing database tables and rows are preserved by the additive refresh-session migration. Refresh tokens issued before the update require one fresh sign-in. Existing access tokens retain their configured expiry.
- Commands for the inactive response mode stay scoped to that mode. Existing enforced reconciliation still cancels pending commands when their blocks are confirmed rolled back.
- Stop a legacy helper before replacing it. The per-namespace lock coordinates helpers that implement it. Persistent shutdown cleanup failure produces an error and a failed CLI exit.
- The live packet queue cap is a memory and backlog limit. The number of concurrently tracked flows is still governed by timeout and traffic cardinality, and a separate active-flow limit would need its own accuracy and throughput validation.
