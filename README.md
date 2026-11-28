# SecureNet AI

The unified seven-class candidate is documented in
[the unified detector guide](<docs/ML Engine/UNIFIED.md>). It combines the five
base weekday CSVs, maps supported Attempted flows to BENIGN, and samples BENIGN
training rows only. Inference now defaults to `unified`; use `dataset="friday"`
or another explicit scope for historical model comparisons.
The [completed unified report](reports/unified/README.md) records the selected
Random Forest, exact results and verification of the preserved earlier runs.

**Evaluation status:** the current scores use connection-held-out splits within
captures and share attack endpoint pairs across partitions. Campaign-independent
detection and sniffer feature parity remain unvalidated. Read the
[validity review and revised priorities](<docs/ML Engine/VALIDITY_REVIEW.md>) before
using headline scores or proceeding toward deployment.

Network intrusion detection and response final-year project combining the unified seven-class
flow classifier, live Scapy capture with 20-feature extraction, bounded cross-flow burst rules,
an authenticated FastAPI + PostgreSQL + React SOC dashboard, optional SMTP/webhook notifications,
and privilege-separated `nftables` enforcement in isolated `netns` labs. See `AGENTS.md` and
[the Sprint 9 summary](docs/SPRINT_9.md) for current scope and verified evidence.

Detailed ML methodology, weekday results and limitations are in
[the ML engine documentation](<docs/ML Engine/ML_ENGINE.md>).
See the [documentation index](docs/README.md) for other references.

---

## Platform Support (Linux, macOS, Windows)

The `.sh` scripts under `scripts/` are **Linux-only** helper wrappers because real firewall enforcement (`nftables` + `SO_PEERCRED` Unix sockets in [`backend/fw_helper.py`](backend/fw_helper.py)) and isolated multi-host labs (`unshare`, `ip netns`, `nft`) require Linux kernel features.

| Feature                                              | Linux                         | macOS                             | Windows                                                   |
| ---------------------------------------------------- | ----------------------------- | --------------------------------- | --------------------------------------------------------- |
| **Backend API + React Dashboard**                    | Full (`uvicorn` or Docker)    | Full (`uvicorn`)                  | Full (`uvicorn` or WSL2)                                  |
| **ML Training, Eval & Offline PCAP Prediction**      | Full                          | Full                              | Full                                                      |
| **Live Capture (`-i <iface> --predict --respond`)**  | Full (`sudo` / `CAP_NET_RAW`) | Supported (`sudo`, e.g. `-i en0`) | Requires **Npcap** (or use **WSL2**)                      |
| **Real Firewall Blocking (`--enforce`, `nftables`)** | Full                          | Not supported (`dry_run` only)    | Not supported natively (use **WSL2** / Linux VM)          |
| **`./scripts/*.sh` (`demo_live.sh`, `netns_*.sh`)**  | Full                          | Run Python/npm commands directly  | Use **WSL2 (Ubuntu)** or run Python/npm commands directly |

> **Docker note:** [`compose.yaml`](compose.yaml) uses `network_mode: host` to connect to a local PostgreSQL instance on Linux. On macOS or Windows, run the Python backend directly (`uvicorn`) or use WSL2.

---

## Setup & Quickstart

### 1. Install Dependencies & Build Frontend

**Linux / macOS:**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
npm --prefix frontend ci
npm --prefix frontend run build
```

**Windows (PowerShell):**

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
npm --prefix frontend ci
npm --prefix frontend run build
```

### 2. Configure Database & Credentials (First-Time Setup)

Use an explicit PostgreSQL URL (or SQLite for local testing) — see [the backend guide](docs/BACKEND.md):

**Linux / macOS:**

```bash
.venv/bin/python -m backend.manage init-config --database-url "<your PostgreSQL URL>"
.venv/bin/python -m backend.manage export-sensor-env runtime/sensor.env
.venv/bin/python -m backend.manage migrate
```

**Windows (PowerShell):**

```powershell
.venv\Scripts\python -m backend.manage init-config --database-url "<your PostgreSQL URL>"
.venv\Scripts\python -m backend.manage export-sensor-env runtime\sensor.env
.venv\Scripts\python -m backend.manage migrate
```

### 3. Start the Backend & Dashboard

**Linux / macOS:**

```bash
.venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8010 --workers 1 --no-access-log --log-level warning
```

**Windows (PowerShell):**

```powershell
.venv\Scripts\python -m uvicorn backend.main:app --host 127.0.0.1 --port 8010 --workers 1 --no-access-log --log-level warning
```

Open **`http://127.0.0.1:8010`** and sign in with the credentials stored locally in `runtime/admin-login.txt`.

---

## How to Run the ML Model

By default, inference loads the **unified 7-class Random Forest** bundle (`ml_engine/models/unified_v1/inference_bundle.pkl`), classifying each flow as `BENIGN`, `BOTNET`, `BRUTE_FORCE`, `DDOS`, `DOS`, `PORTSCAN`, or `WEB_ATTACK`.

### Option A — Predict on an Offline PCAP File (All OSes)

```bash
# Linux / macOS (Windows: replace .venv/bin/python with .venv\Scripts\python)
.venv/bin/python -m sniffer.main -r path/to/capture.pcap --predict

# With dry-run response policy & alert logging (writes to runtime/alerts.jsonl)
.venv/bin/python -m sniffer.main -r path/to/capture.pcap --predict --respond
```

### Option B — Predict on Live Network Traffic (Dry-Run)

```bash
# Linux (auto-detects default interface via demo_up.sh, or pass -i wlan0 / -i eth0):
./scripts/demo_up.sh --mode live-dry-run

# Or run the sensor directly (Linux/macOS; replace wlan0 with en0 on macOS):
sudo .venv/bin/python -m sniffer.main -i wlan0 -f "ip" --predict --respond --api-url http://127.0.0.1:8010
```

On **Windows** (with Npcap installed, from an Administrator PowerShell):

```powershell
.venv\Scripts\python -m sniffer.main -i "Wi-Fi" -f "ip" --predict --respond --api-url http://127.0.0.1:8010
```

### Option C — Programmatic Inference in Python (All OSes)

```python
from ml_engine import predict

# Supply all 20 CIC-style flow features (see ml_engine/preprocess.py SELECTED_COLUMNS)
result = predict(features)  # defaults to dataset="unified"
# Returns: {"label": "PORTSCAN", "confidence": 0.99, ...}
```

### Option D — Evaluate or Retrain the Unified Model (All OSes)

To inspect the existing unified model metrics without retraining:

```bash
.venv/bin/python -m ml_engine.evaluate --dataset unified
```

To preprocess and train a fresh unified model (after placing weekday CSVs in `dataset/raw/` and archiving any existing `ml_engine/models/unified_v1/`):

```bash
.venv/bin/python -m ml_engine.preprocess --dataset unified
.venv/bin/python -m ml_engine.train --dataset unified
.venv/bin/python -m ml_engine.evaluate --dataset unified
```

---

## Linux Demo & Enforcement Workflows

- **SOC Dashboard + Live Wi-Fi Dry-Run (`http://127.0.0.1:8010`, PostgreSQL, login in `runtime/admin-login.txt`):**
  ```bash
  ./scripts/demo_up.sh --mode live-dry-run   # live Wi-Fi capture (non-blocking)
  ./scripts/demo_down.sh                      # stop sensor
  ```
- **Interactive Professor Presentation (`http://127.0.0.1:8011`, isolated 7-namespace `br-lan` router + `nftables` gateway + persistent SQLite DB):**
  ```bash
  ./scripts/demo_live.sh
  ```
  Reopens the selected session directory and its stored events, audit records, and credentials across restarts. Read the printed `login.txt` path. Use `--state-dir` for an earlier session or `--new-session` for a separate history. Supports individual lab attacks (`scan`, `brute`, `dos`) and simultaneous multi-lab attacks (`all`) while two benign LAN hosts browse concurrently.
- **Automated 3-Namespace Virtual Raspberry Pi Verification:**
  ```bash
  ./scripts/netns_virtual_rpi_gateway.sh --require-all-detected
  ```

See [the Demonstration Runbook](docs/DEMO_RUNBOOK.md) for full step-by-step walkthroughs.

## Tests

Install development dependencies and run the unified pytest suite:

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

The [test guide](tests/README.md) describes the shared fixtures and parametrized
preprocessing, training, inference, evaluation, normal-reference and sniffer tests.
All test datasets and model outputs use temporary directories. To produce
one combined test report, add `--junitxml=reports/tests/pytest.xml`. Historical
experiment evidence remains indexed in [reports/README.md](reports/README.md).

## Sniffer (flow extraction)

Groups IPv4 packets into flows and prints each completed
flow's 20 features as a JSON line; `--predict` adds the unified model verdict
(detection only, nothing is blocked).

```bash
.venv/bin/python -m sniffer.main -r capture.pcap --predict
sudo .venv/bin/python -m sniffer.main -i eth0 -f "not port 22" --predict
```

Single-packet flows are dropped. CICFlowMeter feature parity has not been
validated by replaying matching source captures; the current extractor has known
timeout/termination departures. See the validity review before using predictions.

## Response integration — dry run

The first response chunk adds a bounded local event queue, repeated-flow policy,
JSONL audit and firewall simulation. To inspect proposed actions on an offline PCAP:

```bash
.venv/bin/python -m sniffer.main -r capture.pcap --predict --respond
```

Events and decisions append to `runtime/alerts.jsonl` (ignored by Git). This mode
cannot execute firewall commands. WEB_ATTACK remains alert-only. See the
[response guide and revised sprint plan](docs/RESPONSE_ENGINE.md) for an offline
demo, settings, queue/failure behavior and the remaining live-validation gates.

## Authenticated backend and persistent delivery

The backend now protects monitoring/admin routes, uses separate sensor credentials,
validates ingestion and handles duplicate delivery idempotently. Sensor delivery
uses a durable outbox, and unblock requests wait for sensor acknowledgement.
Existing databases require the explicit migration and credential setup in the
[backend guide](docs/BACKEND.md). It also covers local setup, browser WebSocket
tickets, retry/dead-letter handling, optional bounded SMTP/webhook notifications, and
remaining limits. Dry-run simulation remains the default; real kernel `nftables` blocking
requires `--enforce` with [`backend/fw_helper.py`](backend/fw_helper.py) (see
[Sprint 5](docs/SPRINT_5.md), [Sprint 7](docs/SPRINT_7.md), and [Sprint 9](docs/SPRINT_9.md)).

## SOC dashboard

To build and start the API and compiled dashboard in Docker using the existing
PostgreSQL configuration, run `docker compose up -d --build --wait` and open
`http://127.0.0.1:8010`. See the [Docker guide](docs/DOCKER.md) for prerequisites,
configuration, logs and shutdown commands.

The React/TypeScript dashboard adapts the supplied TSX component, builds with Vite
and is served by FastAPI with PostgreSQL as the main database. It includes live
alerts, real chart aggregates, filters/provenance and acknowledged dry-run controls.

```bash
npm --prefix frontend ci
npm --prefix frontend run build
.venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8010 --workers 1 --no-access-log --log-level warning
```

Open `http://127.0.0.1:8010`. The existing installation's initial login is stored
privately in `runtime/admin-login.txt`; use the backend guide for fresh setup.
Sessions use a 5-minute access token and 15-day sliding refresh token so reloads stay
authenticated until sign-out or expiry. See the [Sprint 3 guide](docs/SPRINT_3.md),
[Sprint 5 guide](docs/SPRINT_5.md), and [Demonstration Runbook](docs/DEMO_RUNBOOK.md)
for `./scripts/demo_up.sh`, `./scripts/demo_down.sh`, and isolated `netns` enforcement
(`./scripts/netns_lab_demo.sh`).
For development, run `npm --prefix frontend run dev` and open
`http://127.0.0.1:5173`; Vite proxies the API and alert WebSocket. See
[frontend/README.md](frontend/README.md) for the source map and build requirements.

## Monday normal-reference evaluation

Monday is BENIGN-only, so it has no standalone trained attack classifier. It is
prepared as a normal-data reference and evaluated with the four saved weekday
models to measure false alarms, without fitting or selecting models on Monday.
That historical comparison still defaults to those four models. The newer unified
candidate uses Monday in its joint training/split population; its Monday test
subset is reported separately in the unified report.

```bash
.venv/bin/python -m ml_engine.monday --evaluate-only
```

The existing run cleaned 371,621 rows to 369,597 unique flows. Results include the
full reference and a common 189,279-row cohort that excludes numeric inputs or
canonical connections present in any previous train/validation/test partition.
The same restricted rows are used for every model. Monday contains no attack
labels, so attack recall/F1 cannot be assessed. Reused endpoint keys across days
make the connection exclusion conservative.

See [Monday documentation](<docs/ML Engine/MONDAY.md>) and
[the false-alarm report](reports/monday/README.md). Reference data lives in
`dataset/processed/monday_reference.pkl`, eligible row IDs in
`monday_common_cohort.pkl`, and reports in `reports/monday/`. There is no Monday
model bundle or `--dataset monday` supervised option.

After archiving any existing Monday reference/reports, a fresh preparation plus
evaluation uses `.venv/bin/python -m ml_engine.monday`; `--prepare-only` skips
evaluation. Preparation refuses to overwrite an existing reference. To inspect
results without rewriting outputs, open the saved README/JSON directly.

## Tuesday training pipeline

Tuesday reuses the corrected 20-feature pipeline with grouped partitions,
training-only transformations and balanced training class weights.

| Model label       | Raw labels                       |
| ----------------- | -------------------------------- |
| `BENIGN`          | BENIGN                           |
| `FTP_BRUTE_FORCE` | FTP-Patator, including Attempted |
| `SSH_BRUTE_FORCE` | SSH-Patator, including Attempted |

All source families are supported; no labels are deliberately excluded. Original
labels and attempted status remain metadata and appear in the evaluation report.
The family verdict does not establish a successful login or compromise.

To see the trained Tuesday model's results:

```bash
.venv/bin/python -m ml_engine.evaluate --dataset tuesday
xdg-open reports/tuesday/confusion_matrix.png
```

For a new run after archiving any existing Tuesday models, splits and reports:

```bash
.venv/bin/python -m ml_engine.preprocess --dataset tuesday
.venv/bin/python -m ml_engine.train --dataset tuesday
.venv/bin/python -m ml_engine.evaluate --dataset tuesday
```

Artifacts live in `ml_engine/models/tuesday_v1/`,
`dataset/processed/tuesday_splits.pkl` and `reports/tuesday/`. Programmatic
inference uses `predict(features, dataset="tuesday")`. Previous runs are preserved;
omitting the dataset now selects the unified candidate. See `reports/tuesday/README.md` and
`docs/ML Engine/TUESDAY.md` for the measured results and limits.

## Wednesday training pipeline

Wednesday uses the same 20 features, grouped train/validation/test partitions,
training-only scaling and class weights as the corrected Friday/Thursday runs.

| Model label        | Raw labels                            |
| ------------------ | ------------------------------------- |
| `BENIGN`           | BENIGN                                |
| `DOS_GOLDENEYE`    | DoS GoldenEye, including Attempted    |
| `DOS_HULK`         | DoS Hulk, including Attempted         |
| `DOS_SLOWHTTPTEST` | DoS Slowhttptest, including Attempted |
| `DOS_SLOWLORIS`    | DoS Slowloris, including Attempted    |

Heartbleed is explicitly excluded: the source has only 11 rows in one connection
group, insufficient for an independent grouped train/validation/test evaluation.
Original labels/attempted status remain metadata. `DOS_*` labels describe attack
families, not proof of successful compromise. Friday's `DDOS` is a separate label.

For a new run after archiving any existing Wednesday artifacts and reports:

```bash
.venv/bin/python -m ml_engine.preprocess --dataset wednesday
.venv/bin/python -m ml_engine.train --dataset wednesday
.venv/bin/python -m ml_engine.evaluate --dataset wednesday
```

To see existing results, run only the evaluation command or open
`reports/wednesday/README.md`. View its confusion matrix with:

```bash
xdg-open reports/wednesday/confusion_matrix.png
```

Wednesday writes `dataset/processed/wednesday_splits.pkl`,
`ml_engine/models/wednesday_v1/` and `reports/wednesday/`. It does not replace
Friday/Thursday artifacts. Programmatic inference uses
`predict(features, dataset="wednesday")`; omitting the dataset now selects
the unified candidate, including the sniffer CLI's `--predict`.

## Thursday training pipeline

Thursday uses the same 20 features and connection-group split strategy as Friday,
with an explicit label policy in `ml_engine/datasets.py`:

| Model label       | Raw labels                                    |
| ----------------- | --------------------------------------------- |
| `BENIGN`          | BENIGN                                        |
| `PORTSCAN`        | Infiltration - Portscan                       |
| `WEB_BRUTE_FORCE` | Web Attack - Brute Force, including Attempted |
| `WEB_XSS`         | Web Attack - XSS, including Attempted         |

This baseline explicitly excludes Infiltration (including Attempted) and Web
Attack - SQL Injection (including Attempted), because of limited support. Audits
record every excluded label/count; unknown labels cause an error. Attempted and
base labels are merged for attack-family classification, with the original labels
retained as split metadata and reported separately in evaluation. They do not
establish whether a victim was compromised.

```bash
.venv/bin/python -m pytest -q
.venv/bin/python -m ml_engine.preprocess --dataset thursday
.venv/bin/python -m ml_engine.train --dataset thursday
.venv/bin/python -m ml_engine.evaluate --dataset thursday
xdg-open reports/thursday/confusion_matrix.png
```

Preprocessing/training are needed for a new run only. To see existing results,
run just the evaluation command or read `reports/thursday/README.md`.

Thursday writes `dataset/processed/thursday_splits.pkl`,
`ml_engine/models/thursday_v1/`, and `reports/thursday/`. It never replaces Friday's
artifacts. Training refuses to replace an existing corrected run; archive its
model directory and reports before retraining. Thursday preprocessing also refuses
to replace the default splits while a trained Thursday run exists.

For programmatic predictions, supply all raw selected features:

```python
from ml_engine import predict

# features is a dictionary containing all 20 selected feature values.
result = predict(features, dataset="thursday")
```

Omitting `dataset` now uses the unified candidate. Historical weekday classifiers
remain available through an explicit dataset argument. Do not choose a weekday
based on a predicted attack. The unified run recomputes global groups and
partitions across the selected days before joint training.

## Friday training pipeline

Place the local Friday CSV in `dataset/raw/friday.csv`. The expected variant has
the 20 feature names listed in `ml_engine/preprocess.py`, `Label`, `Src IP dec`,
and `Dst IP dec`. IPs are used only to keep related connections in one partition;
they are not classifier inputs. The exact dataset variant/provenance still needs
to be documented.

```bash
python -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
.venv/bin/python -m ml_engine.preprocess
.venv/bin/python -m ml_engine.train
.venv/bin/python -m ml_engine.evaluate
```

The corrected pipeline:

1. Normalizes Friday's four labels and removes invalid rows, repeated model
   inputs and conflicting-label inputs.
2. Reserves approximately 60% training, 20% validation and 20% test data using
   stratified groups. Repeated or reverse-direction connections with the same
   endpoints, ports and protocol cannot cross partitions. Exact feature-vector
   duplicates are removed before splitting, even across different endpoints.
3. Fits the scaler and label encoder on original training rows only. Uses class
   weighting for both models, with no SMOTE, synthetic examples or undersampling.
4. Trains Random Forest and XGBoost, selecting the winner using validation macro
   F1. Test metrics never determine the winner.
5. Evaluates the selected model on the original, unresampled test partition.

Processed CSV values are **raw, not scaled**. Training consumes the versioned
`dataset/processed/friday_splits.pkl` artifact rather than that CSV, preventing
accidental use of an old scaled/resampled CSV.

New artifacts are stored in `ml_engine/models/friday_v2/`. Existing legacy models
in `ml_engine/models/` are preserved. Training refuses to overwrite a nonempty
corrected run directory; archive that directory and its reports before a new run.
Reprocessing changes the split artifact and requires retraining; evaluation checks
that it matches the artifact used for training.

With `dataset="friday"`, the predictor loads `friday_v2/inference_bundle.pkl`, which
contains the selected model, scaler, label encoder and schema together. Supply all 20 raw feature values;
missing, nonfinite or negative inputs are rejected. Empty batches return `[]`.

Reports in `reports/friday/` include cleaning/split counts, source checksum,
training environment, validation metrics, test metrics and a confusion matrix.

This is a within-Friday connection-group evaluation. It does not establish
performance on independent hosts, attack campaigns, future days or live traffic.
The local timestamps lack full date/hour information, so they are not used for a
chronological split. Separate lab validation is required before automatic blocking.
