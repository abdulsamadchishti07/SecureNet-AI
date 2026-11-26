# SecureNet AI project and test-quality audit

Date: 2026-11-26, Asia/Karachi. Reviewed commit: `1224048b7a548bdc1324e85c39360814df880208`.

**Verdict: NEEDS CHANGES.** The main detection/response pipeline works in the isolated live lab, but this audit reproduced **10 application defects**, including authentication races, firewall-helper lifecycle failures, and broken delivery/control paths. The existing tests catch meaningful regressions, but miss several important cross-component and failure scenarios.

Application source was not modified. This directory contains the report, reproducible audit cases, and verification evidence. Databases used for new checks were temporary; firewall traffic/rules were confined to the launcher's private network namespaces. Installed models, private configuration, and the configured application database were preserved.

## Verification results

| Check | Observed result | Evidence |
| --- | --- | --- |
| Existing default Python suite | **485 passed, 1 skipped**, 86.54 s; 5,996 dependency warnings | [pytest.log](pytest.log), [JUnit](pytest.xml) |
| Existing browser suite against a fresh Vite build | **10 passed, 1 failed**, 61.75 s | [browser.log](browser.log), [JUnit](browser.xml) |
| Isolated recheck of failed browser test | **1 passed**, 3.44 s; timing-sensitive test explained below | [browser-expiry-recheck.log](browser-expiry-recheck.log) |
| New Python audit regressions | **10 failed**, 4.06 s, exposing nine distinct application defects; the mixed-threat case runs in both modes | [reproductions.log](reproductions.log), [cases](repro_cases.py), [JUnit](reproductions.xml) |
| New browser authentication regression | **1 failed**, 4.83 s, exposing the tenth defect | [browser-reproductions.log](browser-reproductions.log), [case](browser_repro_cases.py), [screenshot](logout-refresh-race.png) |
| Five targeted code mutations in disposable copies | **2 survived; 3 detected** by the selected existing tests | [mutations.json](mutations.json), [run log](mutation-run.log), [runner](mutation_check.py) |
| Frontend formatting, TypeScript, production build | Passed | [frontend-build.log](frontend-build.log); format check passed in terminal |
| Installed inference bundles versus manifest | **1 passed**; all five registered bundle checksums matched | [installed-models.log](installed-models.log) |
| Strict live capture → model/rules → nftables → API/unblock/recovery lab | **status: ok**, all three vectors mitigated | [live-lab.json](live-lab.json), [live-lab.log](live-lab.log) |
| Dependency consistency | `pip check`: no broken requirements | Terminal verification |
| Tracked diff whitespace | `git diff --check`: passed | Terminal verification |

The failing audit regressions assert the behavior the application should provide. They intentionally remain outside the default `tests/` path so the report documents the failures without changing the existing test suite.

Initial sandbox restrictions prevented Scapy/browser/network checks from running; the results above are from subsequent permitted executions. Those initial restrictions are not application failures. The browser audit and the expiry recheck were ultimately executed in separate processes to avoid duplicate Playwright fixture lifecycles.

## Confirmed findings

Priority P1 means high-priority correctness/security work. P2 means a material defect that should be addressed in the next hardening pass. No P0 finding was established.

### B01 — P1: Logged-out and consumed refresh tokens become valid after API restart

**Location:** `backend/main.py:70`, `backend/main.py:133-138`, `backend/main.py:163-181`.

Revocation lives only in `application.state.revoked_refresh_tokens`. Starting a fresh application loses the entire set. The dictionary also evicts its oldest entry after 10,000 revocations without checking token expiry.

**Reproduction:** Log in, log out, verify refresh returns 401, then start a new app against the same temporary database and signing configuration. The same refresh token returns **200**. This directly reproduces restart loss; capacity eviction is established by the source, not a separate 10,001-request load test.

**Impact:** A retained or stolen token that the operator logged out can regain access during its original refresh-token lifetime, which defaults to 15 days. This requires possession of a valid token; it is not an anonymous authentication bypass.

**Fix:** Persist refresh-session state with expiry and revocation. Rotation/logout must update that state, and cleanup must remove expired records rather than live revocations.

**Test gap:** `tests/test_backend.py:339` checks reuse/logout within one app instance. Add restart and capacity/expiry cases. Audit case: `test_logout_revocation_survives_api_restart`.

### B02 — P1: Two concurrent refresh requests can consume the same token

**Location:** `backend/main.py:163-172`.

The token's revocation lookup happens before a database lookup and a later revocation write. These synchronous request handlers run concurrently; the check and consume operation is not atomic.

**Reproduction:** A barrier at the real session's user lookup forces both requests past the initial revocation lookup. Both requests return **200**, creating two replacement refresh tokens. Expected: one success and one rejection.

**Fix:** Consume the refresh session atomically, preferably with a transaction and a conditional update/unique identity. An in-process lock alone would not solve B01.

**Test gap:** Sequential rotation tests miss the race. Audit case: `test_concurrent_refresh_consumes_token_once`.

### B03 — P1: An in-flight refresh response can undo Sign out

**Location:** `frontend/src/usePlatform.ts:85-154`, especially the unguarded session/token writes at lines 128-154.

`logout()` clears the session but does not invalidate a refresh request already in progress. A later successful response stores a new refresh token and creates a session when it sees that `sessionRef.current` is null.

**Reproduction in the real browser:** Let the proactive refresh start, delay delivery of its real API response, click Sign out and confirm the login screen appears, then deliver that response. The workspace reappears and local storage contains a refresh token: **`workspace_visible=True, refresh_token_stored=True`**.

**Fix:** Track an authentication generation/request identity, abort refresh work on logout, and reject stale results before every token/session write. Ensure a late refresh also cannot overwrite a later login to another account.

**Test gap:** The existing browser sign-out workflow has no in-flight authentication request. See [browser_repro_cases.py](browser_repro_cases.py) and [screenshot](logout-refresh-race.png).

### B04 — P1: A second firewall-helper daemon can replace the live helper's socket

**Location:** `backend/fw_helper.py:378-379`; helper lease state is instance-local.

`start()` unlinks any existing Unix socket without checking whether a live helper owns it. A second helper then binds the same path with its own empty lease state. Its first `hello` initializes the same `ip securenet` table, whose initialization deletes/recreates that table.

**Reproduction:** Start helper A, acquire its lease and block an IP, then start helper B at the same path. B starts successfully and accepts a new lease/table initialization. The reproduction uses real Unix sockets and a recording nft runner; it does not modify host rules.

**Impact:** Restart/duplicate-start mistakes can disconnect the healthy sensor from its helper, reset enforcement and create conflicting watchdog ownership.

**Fix:** Hold a process-wide lock for the helper/table scope before touching the socket. Reject a live endpoint; handle only verified stale sockets. A lock scoped only to a socket filename is insufficient if multiple socket paths can control the same table in one network namespace.

**Test gap:** `tests/test_enforcement.py:295` covers duplicate sensor workers sharing one helper. It does not start two helper daemons. Audit case: `test_helper_duplicate_daemon_cannot_replace_live_socket`.

### B05 — P1: Helper shutdown silently succeeds when firewall rollback fails

**Location:** `backend/fw_helper.py:409-424`.

`close()` stops the watchdog and catches/discards a rollback failure. `main()` subsequently returns success. Rules can therefore remain installed while the component responsible for retrying rollback has stopped.

**Reproduction:** Initialize the helper with a fake runner that fails table deletion. `close()` returns normally with `_table_active=True`. No exception reaches the caller. This verifies error handling; an actual kernel deletion failure was not induced.

**Impact:** Shutdown can leave rules until their individual timeouts while reporting success. It is not necessarily permanent blocking because elements have TTLs.

**Fix:** Make failed cleanup visible through a nonzero exit and logs; use bounded cleanup retries and an explicitly managed recovery path. Do not silently declare clean shutdown after failed deletion.

**Test gap:** `tests/test_enforcement.py:354` checks explicit rollback failure and watchdog retry while the helper is alive. Add failure during the helper's own shutdown. Audit case: `test_helper_shutdown_reports_failed_rollback`.

### B06 — P1: A pending command from another response mode can starve valid unblocks

**Location:** `backend/service.py:204-207`, `backend/worker.py:97-119`, `backend/outbox.py:165-171`.

The API returns pending commands for a sensor across both response modes. The worker raises immediately when a command's mode differs from its current mode. The sender catches that exception, increments a polling-failure counter, and repeats the same batch on the next poll.

**Reproduction:** Feed an enforced worker a batch containing an older `dry_run` unblock followed by a valid `enforced` unblock. It raises **`ValueError: Unsupported sensor command`** before queuing the valid command.

**Impact:** Switching the same sensor identity from dry run to enforcement can leave actual unblocks waiting indefinitely behind an old command. The converse mode switch can also fail, subject to reconciliation timing. TTL/watchdog mechanisms remain independent.

**Fix:** Filter command delivery by mode or explicitly skip commands belonging to another mode while continuing to process matching commands. Define reconciliation/cancellation for commands left by a mode switch and expose polling failures to operators.

**Test gap:** Existing round trips use one consistent mode per fixture. Audit case: `test_other_response_mode_cannot_starve_valid_commands`.

### B07 — P2: A source changing attack class causes valid detections to be rejected

**Location:** `backend/firewall.py:77-79`, `backend/schemas.py:178-185`, `backend/outbox.py:57-58,120`.

For an already blocked IP, `block_ip()` returns the new event's threat at the action level but includes the original block's threat in its block metadata. Ingestion requires both to match the new event's expected threat.

**Reproduction:** Send a `PORTSCAN` candidate and then a `DOS` candidate for the same IP through one controller. HTTP results are **`[201, 422]`**, in both `dry_run` and `enforced` modes. The latter uses a fake helper, not actual kernel changes.

**Impact:** The second event is absent from database/dashboard statistics. HTTP 422 is non-retryable, so normal API delivery retains it as a dead letter rather than repairing it automatically. In live enforcement this can affect already queued observations; dry-run traffic continues producing events after the simulated block.

**Fix:** Keep the existing block's identity and original justification separate from the current detection threat. Validate reused block metadata against its own stored identity instead of requiring it to be relabeled.

**Test gap:** Existing delivery/controller cases do not combine multiple attack classes for one active block. Audit case: `test_existing_block_accepts_a_different_new_threat`, parametrized over both modes.

### B08 — P2: Conflicting rule reason and threat are accepted and reported inconsistently

**Location:** `backend/schemas.py:157-185`, `backend/main.py:45-49`, `backend/service.py:28-36`.

The schema accepts any `rule:` prefix paired with a permitted threat, without requiring the canonical reason-to-threat mapping. The UI/API view uses the submitted threat; SQL aggregates derive the threat from the reason.

**Reproduction:** Ingest `reason="rule:auth_burst"` with `threat="DOS"` and matching DOS block metadata. The API accepts it with **201**, although the canonical mapping identifies auth burst as `BRUTE_FORCE`. Source inspection shows the resulting detail/statistics disagreement. Unknown `rule:` names can also bypass the canonical mapping.

**Fix:** Validate rule names against `RULE_REASON_THREAT` and require the exact mapped threat, then use that single interpretation across all views.

**Test gap:** Hybrid visibility tests submit only valid reason/threat pairs. Audit case: `test_rule_reason_and_threat_must_agree`.

### B09 — P2: Calibration cannot read current enforced dispatcher audit logs

**Location:** `sniffer/calibration.py:18-23`; producer: `backend/worker.py:55-57,214-218`.

The loader skips firewall records but treats reconciliation records as detections. Current enforced dispatcher logs include a reconciliation record at startup and shutdown.

**Reproduction:** Read a log containing a normal startup reconciliation record followed by a valid detection. `load_events()` raises **`KeyError: 'source'`** at the reconciliation record.

**Fix:** Explicitly accept detection envelopes and supported bare-event input; skip recognized lifecycle records. Reject truly malformed detection records with useful line-numbered errors.

**Test gap:** Calibration round trips contain detection records, not the complete mixed audit stream produced by the current worker. Audit case: `test_calibration_accepts_dispatcher_logs_with_reconciliation`.

### B10 — P2: Live capture has an unbounded packet backlog before the bounded response queue

**Location:** `sniffer/capture.py:23-24`.

`queue.Queue()` has no capacity. Scapy's callback can keep enqueuing packets while extraction/inference runs serially in the consumer. The bounded `EventQueue` later in the pipeline does not bound this earlier packet queue.

**Reproduction:** A controlled capture producer enqueues 20,000 items before the consumer advances. After the first yield, **19,999** remain queued with `maxsize=0` and no overflow signal. This demonstrates the missing bound; it is not a measured host OOM or maximum-throughput benchmark.

**Impact:** Sustained traffic above processing capacity can grow memory use and detection delay without a configured limit. The 4 MiB Scapy socket-buffer change does not bound this Python queue.

**Fix:** Define a bounded capture queue with a nonblocking overflow policy, drop/lag counters, and operator-visible capture health. Also evaluate a bound on the active flow table under high-cardinality traffic.

**Test gap:** `tests/test_sniffer.py:221` checks buffer size/interface reload/idle ticks with a fake sniffer, but never sends packets through the callback under producer pressure. Audit case: `test_capture_backlog_is_bounded`.

## Are the tests checking behavior properly?

**Partly. The suite is useful, but a passing run provides substantially less assurance than the test count suggests.** Many parametrized cases repeat one contract across five dataset policies; that is valuable compatibility coverage, not five independent proofs of model validity.

### Confirmed weaknesses in test assertions

| ID | Experiment | Existing tests' result | What is missing |
| --- | --- | --- | --- |
| T01 | Change `train_model()` to select models using the **test** split instead of validation | **45 passed** across `test_training.py` and `test_evaluation.py` | An independent check of which rows reach model selection |
| T02 | Replace computed accuracy with the constant **0.123456** | **15 passed** in `test_evaluation.py` | Numeric report oracles; current assertions mostly check support, keys and matrix shape |
| T03 | Remove refresh-token consumption during rotation | Existing rotation test **failed**, correctly | This check is meaningful but covers sequential reuse only |
| T04 | Remove the response confidence gate | Existing policy check **failed**, correctly | This contract is meaningfully asserted |
| T05 | Force forward-hook configuration to generate an input-only chain | Existing enforcement check **failed**, correctly | Ruleset-generation contract is asserted; actual forwarding still requires the separate namespace lab |

These are five selected mutations, run against relevant existing tests in temporary source copies. They are **not** a project-wide mutation score. The constant-accuracy mutation changed accuracy only; the saved experiment's identifier `fabricated_accuracy_and_fpr` is broader than the actual edit, which is recorded explicitly in [mutations.json](mutations.json).

For T01, the bundle-selection assertion recomputes the winner from metadata produced by the same training execution. It can therefore agree with metadata that was itself computed on the wrong partition. The scaler test directly checks `fit_training_transforms()` on training data; it does not establish which partition the complete selection pipeline used.

Improve these tests with deliberately different validation/test populations and fixed prediction oracles, recording estimators that identify the actual scoring rows, and small hand-computed confusion matrices/accuracy/FPR expectations. Do not assert high accuracy on a convenient synthetic cohort as a substitute.

### T06 — The existing expiry browser test has a timing race

`browser_tests/test_dashboard_browser.py:64-70` installs a forced 401 route immediately after workspace visibility, while initial refresh requests may still be running. It then tries to click Refresh. In the full run, Refresh was disabled and the application returned to login before the click completed; Playwright timed out on the detached button. The isolated rerun passed.

This is evidence of a test synchronization problem, not proof that session expiry is broken. Wait for initial loading to settle before installing the interception, or trigger/observe the relevant request without depending on a button that can disappear during the action. Preserve the separate B03 race regression.

### Coverage assessment by area

| Area | Useful evidence present | Remaining weakness |
| --- | --- | --- |
| Authentication/RBAC | Anonymous/operator rejection, password boundaries, sequential rotation, concurrent login quota reservations | Refresh atomicity/persistence and frontend authentication races |
| Ingestion/database | Validation, idempotency, conflicting identities, provenance, exact block IDs, migration preservation | Mixed threats, rule consistency, mode-switch behavior; default fixtures use SQLite rather than current PostgreSQL integration |
| Outbox/delivery | Restart retention, retries/dead letters, identity checks, API round trips | Cross-mode polling and invalid payloads created by valid controller transitions |
| Firewall helper | Real Unix-socket protocol with fake nft runner, UID checks, leases, retry behavior, generated forward chains | Duplicate helper ownership and helper-process shutdown failure |
| Capture/extraction | Packet arithmetic, flow lifecycle, exclusions, synthetic parity reference | Backpressure/capacity, original-exporter parity, broader traffic mix |
| Training/inference | Small real RF/XGBoost fits, training scaler statistics, feature order, artifact identity and tamper rejection | Selection-partition leakage mutation survives; current evaluation-number assertions are weak |
| React/browser | Real built JavaScript, loopback API, controls, roles, pagination, reconnect, hybrid badges | In-flight auth transitions, flaky expiry synchronization, longer-lived sessions/multiple tabs |
| Benchmark scripts | Safety guards, aggregation arithmetic, FTP dialogue and strict miss-reporting behavior | Most unit tests do not execute real attacks; kernel/network evidence comes from separate opt-in labs |

No line/branch coverage percentage is claimed: coverage tooling was not installed. No repository CI workflow was found; browser tests, installed-model checks and privileged labs are outside the normal default command. External CI configuration was not inspected.

## Pipeline findings and working behavior

| Pipeline | Current assessment |
| --- | --- |
| Capture → feature extraction → inference → response | Passed the fresh strict live lab for its three bounded scenarios; capacity remains vulnerable to B10 |
| Response → durable delivery → API/database → dashboard | Normal routes are exercised; B07 can reject valid controller output, and B08 causes interpretation disagreement |
| API unblock → command poll → helper → acknowledgement | Normal single-mode round trip works; B06 breaks mode transitions |
| Sensor crash → watchdog → recovery/reconciliation | Fresh live lab passed SIGKILL rollback, startup DB reconciliation and SIGTERM exit 0; helper-daemon duplication/shutdown failure are distinct uncovered paths |
| Audit JSONL → policy calibration | Broken for mixed enforced logs by B09 |
| Train → evaluate → serve | Normal temporary small-model fixtures and installed hashes pass; T01/T02 expose assurance gaps rather than demonstrating present model-selection leakage or fabricated current metrics |
| Login → refresh → logout | Sequential cases pass; B01/B02/B03 break revocation and race guarantees |

The fresh live lab reported PORTSCAN mitigation at **0.537121 s** through the model, BRUTE_FORCE at **0.761096 s** through `rule:auth_burst`, and DOS at **2.337020 s** through `rule:service_flood`. These are observed upper-bound latencies for one isolated synthetic-socket run, including polling/probe effects. Its policy was **0.50 confidence / 2 flows / 10 s**, not serving defaults. These values are acceptance evidence, not a performance benchmark.

The raw model labels for that run's BRUTE_FORCE and DOS observations remained BENIGN (16 and 34 emitted flows respectively). The rule layer supplied mitigation. The project documents this domain-shift limit; the fresh result supports that distinction. Passing the hybrid pipeline does not establish ML-only live recall.

The existing Sprint 9 real-tool benchmark, virtual gateway results and non-LRO ablation were reviewed as saved evidence/code, not regenerated in this audit. Original CIC capture/exporter parity, broad independent-host evaluation and production false-block rates remain unestablished. WEB_ATTACK's alert-only restriction and preserved dry-run defaults are appropriate existing safeguards.

## Recommended repair order

1. Fix authentication as one coordinated backend/frontend change: durable, atomic refresh-session state plus stale-response rejection after logout/login. Add restart, concurrency and delayed-response browser tests first.
2. Fix helper singleton ownership and visible shutdown cleanup failure. Verify these with recording-runner/socket tests, then isolated kernel failure/recovery tests where practical.
3. Fix cross-mode command delivery and mixed-threat block metadata. Add full dispatcher → API → outbox/lifecycle tests using one sensor identity across those transitions.
4. Enforce canonical rule identities, repair calibration record dispatch, and bound capture backlog with observable drops/lag.
5. Strengthen model-selection/report-number tests so both surviving mutations fail. Stabilize the expiry browser test and establish explicit gates for browser/build checks, with separate opt-in PostgreSQL/kernel/installed-model jobs.

## Reproducing this audit

Run from the project root. Commands below write only new evidence/temporary fixtures except that the frontend build regenerates ignored `frontend/dist/`. Browser and Unix-socket tests need an environment that permits those processes/sockets. Do not combine the standalone browser audit file and `browser_tests/` in one pytest process because the imported fixtures can create duplicate session-scoped Playwright lifecycles.

```bash
.venv/bin/python -m pytest tests/ -q
npm --prefix frontend run format:check
npm --prefix frontend run build
.venv/bin/python -m pytest browser_tests/ -q
.venv/bin/python -m pytest reports/project_audit_2026-11-26/repro_cases.py -v --tb=short
.venv/bin/python -m pytest reports/project_audit_2026-11-26/browser_repro_cases.py -v --tb=short
.venv/bin/python reports/project_audit_2026-11-26/mutation_check.py
```

Audit regression failures are expected until the corresponding defects are fixed. The mutation runner changes only disposable source copies and replaces its own result files. The saved live lab result is already included; its launcher must always create private namespaces before any firewall operation.

Scope: broad repository review of backend/auth/schema/persistence/outbox/enforcement, capture/extraction/events/rules, ML preprocessing/training/inference/evaluation and exploratory tooling, React API/session/display paths, launchers, lab harnesses, Docker inputs, and the existing test fixtures/assertions. This is not an exhaustive proof of absence of other defects, a dependency vulnerability scan, a new full-dataset training experiment, or production validation. No fixes, commits or pushes were made.

Workspace note: `reports/sprint9/virtual_rpi_gateway.json` changed concurrently near report completion. This audit did not launch that gateway run or alter that file; the change was preserved and is not used for the fresh live-lab timing claims above.
