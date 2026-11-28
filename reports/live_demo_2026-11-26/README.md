# Interactive live demonstration verification

Start from your own terminal with `./scripts/demo_live.sh`, then open `http://127.0.0.1:8011`. The private login file is printed by the script. Follow [the professor presentation walkthrough](../../docs/DEMO_RUNBOOK.md#7-interactive-professor-presentation).

The demo uses fixed private targets in a fresh gateway namespace, temporary application configuration, its own retained SQLite database, and a host-loopback HTTP/WebSocket relay. Attack commands are selected from the existing bounded gateway scenarios. A normal HTTP client continues throughout. Each scenario pauses with its block active for dashboard inspection and manual unblock.

The rehearsal verified real browser login and live WebSocket connection through the relay. The dashboard showed one enforced scan block and its subsequent sensor-acknowledged unblock. All three attack scenarios verified forwarded packet loss and recovery. The local webhook receiver recorded three real notification deliveries. The crash watchdog, startup reconciliation, and SIGTERM recovery also passed.

After teardown, the demo database held 319 detection rows. Audit detection counts matched the database. Three manually unblocked blocks and one watchdog-rolled-back block were retained. The outbox was empty. All 217 normal HTTP requests succeeded.

- [Browser baseline screenshot](browser-baseline.png)
- [Active enforced block screenshot](browser-blocked.png)
- [Acknowledged unblock screenshot](browser-unblocked.png)
- [Machine-readable verification](verification.json)

The targeted existing backend, enforcement, and benchmark tests passed 95 cases. Three new tests passed for real bidirectional relay delivery, rejection outside the isolated namespace, and refresh of the presentation controller's expired API session. The notification delivery demonstration uses a receiver inside the lab. Remote email or remote webhook receipt needs its own configuration and validation.

The lab's random credentials remain in its private runtime directory. Persisted demonstration data is separate from the configured PostgreSQL application database. Model/rule sources remain visible, including the existing model limitations on brute-force and DoS traffic. Gateway namespace lifetime is one hour and demonstration blocks expire after 15 minutes. Quit or Ctrl+C tears down the session and preserves evidence.
