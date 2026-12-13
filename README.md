# Honeypots Normalization Pipeline

**Innovation Lab 2 and 3, FH Technikum Wien | Team 11**  
Supervisor: MSc. Recep Balıbey

---

## Overview

This project collects raw logs from four honeypot sensors (**Cowrie**, **Endlessh**, **Heralding**, and **Nginx**) and normalizes them into a single Unified Common Event Schemastored in a SQLite database. The unified dataset enables cross-sensor correlation and attacker behavior analysis.

For the data analysis read docs/analysis_normalized_data.md. For the InnoLab 3 results (behavior categories, features, clustering) start with docs/attacker_profiles.md.

The py-scripts are build for Windows.

> **Note:** The `blob/` directory (raw log files) and `honeypot_normalized.db` (about 47 GB) are **not included** in this repository due to their size. Raw logs can be downloaded from **Azure Blob Storage**.

---

## Folder Structure

```
honeypots-normalization/
├── blob/                          # Raw honeypot log files (NOT in repo — download from Azure)
│   ├── cowrie/                    #   JSON Lines logs (SSH/Telnet honeypot)
│   ├── endlessh/                  #   Syslog plain-text logs (SSH tarpit)
│   ├── heralding/                 #   CSV + JSON Lines logs (credential harvester)
│   └── nginx/                     #   JSON Lines logs (HTTP honeypot)
│
├── scripts/                       # Python pipeline scripts
│   ├── normalizer.py              #   Parses all sensors → inserts into SQLite (UCES) & enriches session metrics
│   ├── db_analyzer.py             #   Runs cross-sensor queries & human attacker detection → outputs JSON
│   ├── md-generator.py            #   Reads analysis JSON → renders Markdown report
│   ├── ml_features.py             #   Exports one row per Cowrie command session (reads the database)
│   ├── ml_cluster.py              #   K-Means and DBSCAN on the exported sessions, time-based split
│   ├── ml_profiles.py             #   Rule-based behavior categories, compared with the clusters (CSV only)
│   ├── ml_text_cluster.py         #   Clustering on command words only, novelty of test sessions (CSV only)
│   ├── ml_payloads.py             #   Download servers, payload hashes and login credentials (CSV only)
│   ├── session_outcomes.py        #   All Cowrie sessions per class, month and sensor (reads the database)
│   ├── test_rules.py              #   Checks the fixed intent-tag and typo rules of db_analyzer.py
│   └── nginx/                     #   Nginx-only analysis and report generator
│
├── scripts-out/                   # Script output files
│   ├── analyzer_results.json      # Cross-sensor analysis results (JSON)
│   ├── nginx_analyzer_results.json
│   ├── ml/                        # Sprint 3 sample: session features, clusters, reports and plots
│   ├── ml_text/                   # Text-only clustering on the Sprint 3 sample
│   └── ml_full/                   # All command sessions (large CSV files are not in git, re-create them)
│
├── docs/                          # Project documentation
│   ├── project_documentation.md   # Full schema, parser details, workflow
│   ├── analysis_normalized_data.md# Data analysis and answers to interesting questions
│   ├── nginx_analysis.md          # Nginx honeypot analysis (data until June 2026)
│   ├── attacker_profiles.md       # Behavior categories, bot or human criterion, activity type per IP
│   ├── feature_catalog.md         # Command, payload and credential features
│   ├── clustering_evaluation.md   # What the clusters mean and how good they are
│   ├── methods.md                 # The ML methods and metrics, each with a source
│   ├── payloads_and_credentials.md# Loaders, download servers and passwords
│   ├── greynoise_check.md         # Outside check of top IPs with GreyNoise
│   └── final_report_draft.md      # Draft of the InnoLab 3 final report
│
└── honeypot_normalized.db         # Unified SQLite database (about 47 GB, NOT in repo)
```

---

## Unified Common Event Schema (UCES)

All events are stored in a single `events` table:

| Field | Type | Description |
|---|---|---|
| `event_id` | TEXT (PK) | SHA-256 hash — ensures idempotency |
| `timestamp` | TEXT | ISO 8601 UTC |
| `sensor_type` | TEXT | `cowrie`, `endlessh`, `heralding`, `nginx` |
| `sensor_instance` | TEXT | Specific sensor ID |
| `src_ip` | TEXT | Attacker source IP |
| `src_port` | INTEGER | Attacker ephemeral port |
| `dst_port` | INTEGER | Target port on the honeypot |
| `event_category` | TEXT | `authentication_attempt`, `command_execution`, `connection_established`, `payload_delivery`, `other` |
| `payload` | TEXT | Credentials, commands, URLs, etc. |
| `session_id` | TEXT | Session identifier |
| `raw_data` | TEXT | First 1000 chars of original log line |
| `src_country` | TEXT | Two-letter country code (via `iptocc`) |
| `attack_type` | TEXT | `automated`, `human_or_manual`, or `uncertain` |

---

## Pipeline Usage

### 1. Download raw logs
Download the `blob/` directory from **Azure Blob Storage** and place it at `C:\honeypots-normalization\blob\`.

### 2. Install dependencies
```bash
pip install iptocc
```

### 3. Run the normalizer
```bash
python scripts/normalizer.py
```
This single standalone script parses all log files, performs SHA-256-based deduplication, handles appended continuous logs, inserts events into `honeypot_normalized.db` via UPSERT, and autonomously computes and enriches behavioral session metrics (`command_count`, `unique_command_count`, `session_duration`, `time_gap_mean`, `repetition_ratio`) directly in SQLite. Re-running it safely skips already-processed historical files in seconds.

### 4. Run the analyzer
```bash
python scripts/db_analyzer.py
```
Runs the SQL queries and generates `scripts-out/analyzer_results.json`.

### 5. Generate the Markdown report
```bash
python scripts/md-generator.py
```
Reads `scripts-out/analyzer_results.json` and renders the `docs/analysis_normalized_data.md` report.

### 6. Clustering and behavior categories (InnoLab 3)
```bash
pip install pandas scikit-learn matplotlib
python scripts/ml_features.py     # reads the database, writes scripts-out/ml/session_features.csv
python scripts/ml_cluster.py      # K-Means and DBSCAN, writes cluster_report.md and plots
python scripts/ml_profiles.py     # behavior categories, writes profile_report.md (no database needed)
```

Full data set (all command sessions, Sprint 4 and 5). Pass the paths explicitly:
```bash
python scripts/ml_features.py --share 1.0 --out scripts-out/ml_full/session_features.csv   # about 10 minutes
python scripts/session_outcomes.py --out scripts-out/ml_full      # about 5 minutes
python scripts/ml_cluster.py --features scripts-out/ml_full/session_features.csv --out-dir scripts-out/ml_full
python scripts/ml_profiles.py --dir scripts-out/ml_full
python scripts/ml_text_cluster.py --features scripts-out/ml_full/session_features.csv --out scripts-out/ml_full
python scripts/ml_payloads.py --dir scripts-out/ml_full
python scripts/test_rules.py      # checks the rule fixes in db_analyzer.py
```

---

## Dataset Summary (Jan – October 2026)

| Honeypot | Total Events | Unique IPs |
|---|---|---|
| Cowrie | 17,331,809 | 36,332 |
| Heralding | 26,486,528 | 71,034 |
| Nginx | 322,870 | 12,932 |
| Endlessh | 7,090 | 981 |
| **Total** | **44,148,297** | **100,411** |

---

## Documentation

- [`docs/project_documentation.md`](docs/project_documentation.md) — Full schema, parser details, attack classification methodology, and query examples.
- [`docs/analysis_normalized_data.md`](docs/analysis_normalized_data.md) — Gathered Data.
- [`docs/attacker_profiles.md`](docs/attacker_profiles.md): behavior categories with definitions, rules and numbers.
- [`docs/feature_catalog.md`](docs/feature_catalog.md): which features describe a session and which are missing.
- [`docs/clustering_evaluation.md`](docs/clustering_evaluation.md): interpretation of the clustering runs (Sprint 3 to 5).
- [`docs/methods.md`](docs/methods.md): the ML methods and metrics, each with a source.
- [`docs/payloads_and_credentials.md`](docs/payloads_and_credentials.md): loaders, download servers and passwords.
- [`docs/greynoise_check.md`](docs/greynoise_check.md): outside check of the top IPs with GreyNoise.
- [`docs/final_report_draft.md`](docs/final_report_draft.md): draft of the final report.
