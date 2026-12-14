# InnoLab 3 — Project Changelog

**Project**: Honeypots Normalization & Behavioral Intelligence  
**Institution**: FH Technikum Wien — InnoLab 3 | Team 11  
**Supervisor**: MSc. Recep Balıbey  

---

## [InnoLab 3 — Update 1] Behavioral Metrics & In-Place Normalization Engine
*Date: October 23, 2026*

### 1. Executive Summary (Talking Points for Supervisor)
- **Objective**: Transitioned the honeypot dataset from simple event storage to deep behavioral profiling without rebuilding the ~18 GB historical SQLite database.
- **Key Delivery**: Consolidated the entire pipeline into a single standalone script (`python scripts/normalizer.py`) that autonomously updates schema, handles appended dates, and computes session metrics in-place.
- **Zero-Scrape In-Place Backfill**: All metrics are calculated directly from existing SQLite records—no re-downloading or re-parsing 12 months of raw Azure blob storage logs.

---

### 2. What Was Added & Changed

#### A. Five New Behavioral Session Attributes
Added to both the `events` table and a dedicated `sessions` table:
1. `command_count`: Total number of commands executed in the session.
2. `unique_command_count`: Number of distinct commands executed.
3. `session_duration`: Session duration in seconds ($\max(\text{timestamp}) - \min(\text{timestamp})$).
4. `time_gap_mean`: Average inter-command latency (keystroke pacing in seconds).
5. `repetition_ratio`: Degree of command redundancy ($1 - \frac{\text{unique}}{\text{total}}$).

#### B. Normalizer Upgrades (`scripts/normalizer.py`)
- **Single-File Pipeline**: Consolidated all ingestion, schema evolution, and backfill into `normalizer.py`.
- **Incremental & Appended Log Fix**: Upgraded file detection to check both the first and last log line of each file. Continuous growing files (e.g., `access.log`) now correctly ingest newly appended dates rather than skipping the entire file.
- **Non-Destructive UPSERT**: Employs SQLite `INSERT ... ON CONFLICT(event_id) DO UPDATE SET ...`, allowing seamless ingestion of new records while enriching existing records in-place without primary key collisions.
- **Resilient Geolocation**: Hardened IP lookup with `safe_country_code()` to eliminate crashes on private/bogon IPs.

#### C. Threat Intelligence & Visualization (`scripts/db_analyzer.py` & `scripts/md-generator.py`)
- **Attacker Typing Cadence**: Classifies sessions by inter-command gap into:
  - *Burst Scripts (<0.5s)*: 72.4% of command sessions (automated botnet loaders).
  - *Fast Bot Recon (0.5s–2.0s)*: 21.1% (automated scanners awaiting prompt returns).
  - *Paced Scripts (2.0s–5.0s)*: 5.8% (throttled evasion bots).
  - *Human Interactive Pace (>=5.0s)*: 0.7% (manual exploration).
- **Behavioral Threat Archetypes**: Clusters sessions into *Diverse Malware Chains*, *Standard Automated Recon*, *Monotonous Redundant Loopers*, and *Single-Command Probes*.
- **Rich Visualizations**: Added Unicode visual distribution bars (`█████████░░░`) and a Mermaid decision flow to [`docs/analysis_normalized_data.md`](docs/analysis_normalized_data.md).

---

### 3. Pipeline Execution (3 Commands)

```powershell
# 1. Normalize logs, add attributes, and enrich sessions in-place
python scripts/normalizer.py

# 2. Extract deep analytical findings & session telemetry
python scripts/db_analyzer.py

# 3. Render visual Markdown report
python scripts/md-generator.py
```


## [InnoLab 3 — Update 2] Human Attacker Identification & Natural Stumbles Engine
*Date: October 23, 2026*

### 1. Executive Summary
- **Objective**: Enhanced accuracy and coverage for identifying genuine human attackers across Cowrie honeypot sessions while strictly eliminating false-positive bot script noise.
- **Key Delivery**: Implemented multi-signal human detection in `scripts/db_analyzer.py` and calibrated terminal window dimensions in `scripts/normalizer.py`.

---

### 2. Changes & Enhancements

#### A. Expanded Real-World Typo Matching (`scripts/db_analyzer.py`)
- Removed artificial token `passwwd`.
- Preserved operational typo `sudp` (for `sudo`).
- Added token-accurate matches for common human terminal slips:
  - `sl` instead of `ls` (scoped to whole commands/arguments to avoid false-matching `sleep`)
  - `cd /ect` instead of `cd /etc`
  - `whomi` instead of `whoami`
  - `gerp` instead of `grep`

#### B. Whitelisted Standard Administration Tools
- Completely removed standard Linux utilities from `bot_sigs`: `free -m`, `lscpu`, `crontab`, `chmod`, `curl`, `wget`, `awk`, and `disable_firewall`.
- Threat actors and operators inspecting memory, CPU, or download utilities are no longer mistakenly disqualified as bots.

#### C. Independent Text Editor Flagging
- Decoupled `has_editor` (`nano`, `vi`, `vim`) from command length restrictions. Invoking an interactive editor now acts as an independent "OR" signal.

#### D. Calibrated Terminal Resizing Threshold (`scripts/normalizer.py`)
- Window size negotiation (`cowrie.client.size`) only sets `attack_type = 'human_or_manual'` if both width and height are $\ge 100$ pixels.
- Automated tools and default SSH scanners requesting $80 	imes 24$ terminal sizes remain neutral (`uncertain`).

#### E. Natural Human Stumbles and Quick Retries Feature
- Parses chronological command sequences and identifies error-and-remediation pairs executed within human reaction limits ($0.4\text{s} \le \Delta t \le 8.0\text{s}$):
  - `sl` $\to$ `ls`
  - `cd/` $\to$ `cd /`
  - `cd ..` followed by `ls`
  - `sudp` $\to$ `sudo`
  - `cd /ect` $\to$ `cd /etc`
  - `whomi` $\to$ `whoami`
  - `gerp` $\to$ `grep`
  - Dynamic single-character typo correction to valid Linux core utilities.
- Disqualifies sub-second bursts ($< 0.4\text{s}$) as automated script dumps.


## [InnoLab 3 - Update 3] Behavior Categories, Feature Catalog and Clustering Evaluation
*Date: November 15, 2026*

### 1. Summary
- **Objective**: Close the open Sprint 3 items: define attacker types and behavior categories, identify command, payload and credential features, and interpret the first clustering run.
- **Key Delivery**: Six rule-based behavior categories that cover 99.95% of the 77,984 command sessions in the sample, checked by a script that needs no database access.

### 2. What Was Added
- `docs/attacker_profiles.md`: behavior categories (what), interaction style (how), activity type per source IP (how often), and the criterion for "bot or human".
- `docs/feature_catalog.md`: existing features and their value, findings from the sample, six recommended additions.
- `docs/clustering_evaluation.md`: the 12 K-Means clusters named, quality checks, what ML adds, next experiment.
- `scripts/ml_profiles.py`: applies the categories to `scripts-out/ml/session_features.csv` and compares them with the clusters. Output: `scripts-out/ml/profile_report.md`, `profile_overview.png`.

### 3. Findings That Correct Earlier Statements
- The agreement of 0.94 between clusters and rule profiles (cluster_report.md) is decided by three bot scripts. Counted per behavior family it is 0.20.
- The cadence and archetype shares in Update 1 (72.4% burst and so on) are outdated. See section 6.3 of `docs/analysis_normalized_data.md`.
- Of the 11 sessions flagged as human, two are our own tests and nine are one script (typo rule accepts two-letter differences).
- `crontab -l` is tagged as persistence and `ls /var/log` as cleanup in `db_analyzer.py`. Not fixed yet, planned for Sprint 5.

### 4. How to Run
```powershell
python scripts/ml_profiles.py     # a few seconds, reads CSV files only
```


## [InnoLab 3 - Update 4] Full Data Set, Text-Only Clustering, New Behavior, Payloads and Rule Fixes
*Date: December 14, 2026*

### 1. Summary
- **Objective**: Close the Sprint 4 and Sprint 5 items: run the analysis on all command sessions instead of the sample, cluster on the command words only, measure new behavior over time, describe payloads and credentials, fix the rule errors found in Sprint 3, and start the final report.
- **Key Delivery**: All 259,946 Cowrie command sessions (2026-01-07 to 2026-03-31, 9,252 source IPs) are now categorized. The six categories cover 99.89% of them. Text-only clustering finds the categories again (ARI 0.91 on families), and 99.3% of the test period is known behavior.

### 2. What Was Added
- `scripts/ml_features.py`: full export with `--share 1.0` and `--out`, new columns `cmd_words`, `first_cmd`, `cmd_urls`, `download_urls`, `download_sha`, `login_cred`. Reads the database in one sequential scan (`NOT INDEXED`), about 7 minutes for 44 million events.
- `scripts/ml_text_cluster.py`: K-Means (k 2 to 30) and DBSCAN on the command words only (TF-IDF, cosine), agreement with the categories, and four novelty classes for the test period.
- `scripts/session_outcomes.py`: counts connection scans, brute force, logins without activity and command sessions per sensor and month (one read-only scan).
- `scripts/ml_payloads.py`: download servers, loader files and credentials from the export.
- `scripts/test_rules.py`: 10 checks for the three rule fixes.
- `scripts/ml_cluster.py --out-dir` and `scripts/ml_profiles.py --dir`, so the Sprint 3 scripts also run on the full data. `ml_profiles.py` adds a threshold check for the activity types.
- Docs: `docs/methods.md`, `docs/greynoise_check.md`, `docs/payloads_and_credentials.md`. The final report draft (chapters 1 to 4) is kept in the team's private documentation repository. `docs/attacker_profiles.md` now uses the full data set. `docs/clustering_evaluation.md` has new sections 8 (text-only clustering) and 9 (new behavior over time).
- Outputs: `scripts-out/ml_text/` (text-only run on the sample) and `scripts-out/ml_full/` (all runs on the full data). The two large CSV files in `ml_full` are not committed (see `.gitignore`), re-create them with the commands below.

### 3. Findings
- **Rules fixed in `db_analyzer.py`:** `crontab -l` is recon, not persistence. `/var/log` counts as cleanup only when logs are deleted, emptied or overwritten. A typo needs a one-letter difference (two letters matched `ssh` and `ps`).
- **Sessions without commands:** 68.6% of the 3.7 million Cowrie sessions are connection scans, 22.2% brute force, 2.2% logins without commands, 7.0% command sessions.
- **Why command data ends on 2026-03-31:** after March no Cowrie sensor accepted a login (sensor-cowrie-03 became a Heralding sensor, 02 and 04 stopped, 01 records only connection scans).
- **Text-only clustering:** best k = 7, silhouette 0.46, ARI 0.91 on families. The value is inflated by 211 one-session families of one script. Without one-session families it is 0.64.
- **New behavior:** 99.30% of the test sessions are known behavior. Really new: 161 sessions from 10 IPs, including a check for virtual machines (honeypot detection).
- **Activity types:** 126 IPs (1.4%) produce 52.9% of the command sessions. The high-volume threshold is robust, the low-and-slow class depends on the day limit.
- **Payloads:** 2,796 sessions (1.1%) contain a download. One server delivered the files of 2,539 takeover sessions.
- **GreyNoise:** 23 of 30 sampled IPs could be checked. The free lookup only covers the last 90 days, so most IPs from February and March are no longer known.

### 4. How to Run
```powershell
# full data set (database needed once for the export and the session outcomes)
python scripts/ml_features.py --share 1.0 --out scripts-out/ml_full/session_features.csv   # about 7 min
python scripts/session_outcomes.py                                                        # about 7 min
python scripts/ml_cluster.py --features scripts-out/ml_full/session_features.csv --out-dir scripts-out/ml_full
python scripts/ml_profiles.py --dir scripts-out/ml_full
python scripts/ml_text_cluster.py --features scripts-out/ml_full/session_features.csv --out scripts-out/ml_full
python scripts/ml_payloads.py --dir scripts-out/ml_full
python scripts/test_rules.py
```
