# Final Report (draft): Bot Behavior on an SSH Honeypot

**InnoLab 3, FH Technikum Wien, Team 11:** Christopher Freisinger, Velichka Georgieva, David Kedra, Berdan Kilic
**Supervisor:** MSc. Recep Balıbey

Draft for Sprint 5. Chapters 1 to 4. Chapters 5 to 7 follow in Sprint 6.

**Status note.** All numbers in chapters 2 and 3 come from the full data set (259,946 Cowrie command sessions, 7 January to 31 March 2026, 9,252 source IPs) unless they are marked "sample". The sample is the Sprint 3 sample of 77,984 command sessions from 17 February to 31 March 2026. Details: `docs/attacker_profiles.md`, `docs/clustering_evaluation.md` and `docs/payloads_and_credentials.md`.

---

## 1. Introduction and goal

Honeypots collect a lot of attack traffic, but raw logs do not tell us what the attackers actually do. Our goal is:

> **To build a documented catalog of bot behaviors on the SSH honeypot, and to give an honest answer to the question "what does machine learning add to our rules?"**

The supervisor asked for two things. Every class we show must be clearly defined and documented. And we must compare our hand-written rules with a clustering method. We answer three questions.

| # | Question | Chapter |
|:--|:---|:---|
| F1 | Which behaviors exist on the honeypot, and how often does each one occur? | 3 |
| F2 | Does clustering find the same groups without knowing our rules? | 5 |
| F3 | How much really new behavior appears over time? | 6 |

**What we deliberately do not do:**

- We build no model that separates bots from humans. We only describe a criterion and check it by reading sessions.
- We use no neural network.
- We do no real-time detection. All analysis runs on stored data.
- We make no attribution. A category describes behavior, not a person or a group. The same behavior from many IPs is not proof of one actor.

---

## 2. Data and pipeline

### 2.1 Sensors and size

Four honeypots ran in parallel. Their logs have different formats (JSON Lines, syslog text, CSV). We normalized all of them into one database.

| Sensor | Type | Events | Source IPs | Period |
|:---|:---|---:|---:|:---|
| Cowrie | SSH honeypot | 17,331,809 | 36,332 | 2026-01-07 to 2026-10-22 |
| Heralding | Credential harvester | 26,486,528 | 71,034 | 2026-04-01 to 2026-10-23 |
| Nginx | HTTP honeypot | 322,870 | 12,932 | 2026-04-08 to 2026-10-23 |
| Endlessh | SSH tarpit | 7,090 | 981 | 2026-03-29 to 2026-10-22 |
| **Total** | | **44,148,297** | | **2026-01-07 to 2026-10-23** |

### 2.2 Normalization

A Python pipeline (`normalizer.py`) reads the raw files of all four sensors. It maps every event to one shared schema, the Unified Common Event Schema (UCES), and stores it in a SQLite database. Each event has a timestamp, sensor type, source IP, ports, an event category, a payload and a session ID. The event categories are `authentication_attempt`, `command_execution`, `connection_established`, `payload_delivery` and `other`. The pipeline is idempotent: each event ID is a SHA-256 hash of its key fields, so a second run does not create duplicates. A separate `sessions` table keeps session metrics such as command count, duration and mean time between commands. A second script (`db_analyzer.py`) runs the analysis queries.

### 2.3 Unit of analysis

The unit of analysis is the **Cowrie command session**: one SSH session in which the attacker typed at least one command. Cowrie recorded 3,706,172 sessions in total. Only 259,946 of them contain commands. The other 93% never reach a shell or do nothing in it. They are covered in chapter 3.1. For some questions the unit is the source IP, because one IP can open many sessions.

### 2.4 Data limits

- **Command data ends on 31 March 2026.** Cowrie logged events until 22 October 2026, but the data contains no command sessions after 31 March. The sensors explain it: sensor-cowrie-02 has no sessions after February, sensor-cowrie-04 stops in March, sensor-cowrie-03 runs as a Heralding sensor from April, and sensor-cowrie-01 records only connection scans and a few failed logins from March on. After March no Cowrie sensor let an attacker in. All behavior statements therefore refer to January to March 2026.
- **Low-interaction honeypot.** Cowrie imitates a shell. It does not run a real system. An attacker who notices this may leave early or behave differently.
- **Truncated text.** Command text in the feature export is cut at 400 characters, and `raw_data` in the database at 1,000 characters. Keyword rules only see the beginning of long sessions.

---

## 3. Behavior categories

We describe behavior on three levels. Each level answers one question and keeps its own short rules. Mixing them in one list would create overlapping classes.

| Level | Question | Unit |
|:---|:---|:---|
| 1. Behavior category | What did the session do? | one session |
| 2. Interaction style | How were the commands sent? | one session |
| 3. Activity type | How often does the source come back? | one source IP |

The rules are written as code (`category()`, `style()` and `activity()` in `scripts/ml_profiles.py`). Each session gets exactly one category. The rules are checked in a fixed order and the first match wins.

### 3.1 Sessions without commands

These sessions are 93% of all Cowrie sessions (3,446,226 of 3,706,172) and all of Heralding and Endlessh.

| Category | Rule in plain words | Cowrie sessions | Share |
|:---|:---|--:|--:|
| Connection scan | Connects and leaves. No login attempt, no command. | 2,541,904 | 68.59% |
| Brute force | Tries credentials, never gets in, no command. | 821,851 | 22.18% |
| Login without activity | Logs in successfully and sends no command. | 82,471 | 2.23% |
| (Command session, chapter 3.2) | At least one typed command. | 259,946 | 7.01% |

Logins and commands only occur from January to March 2026. From April on, the remaining Cowrie sensor records connection scans only (chapter 2.4).

### 3.2 Sessions with commands

Share is the share of the 259,946 command sessions.

| # | Category | Rule in plain words | Sessions | Share | IPs |
|--:|:---|:---|--:|--:|--:|
| 1 | Targeted device and data search | Commands look for a specific device or data set, such as a MikroTik router (`/ip cloud print`), Telegram Desktop data or SMS modem files | 266 | 0.10% | 128 |
| 2 | Full takeover chain | Changes access (SSH key or password) and also inspects or changes the system | 6,269 | 2.41% | 1,355 |
| 3 | SSH key backdoor | Changes access and does nothing else | 61,008 | 23.47% | 5,311 |
| 4 | Malware download or execution | Downloads or starts a program, no access change | 851 | 0.33% | 209 |
| 5 | Login check | One harmless `echo` command to test that the shell works | 111,660 | 42.96% | 45 |
| 6 | System reconnaissance | Only reads system information (`uname`, `pwd`, `ls`, `cat` and similar) | 79,594 | 30.62% | 3,250 |
| - | Other / not covered | Nothing above matched | 298 | 0.11% | 228 |

"Access change" means that the persistence tag is set and the commands contain `authorized_keys`, `chpasswd`, `passwd`, `useradd` or `adduser`. The second condition was added because `crontab -l` used to set the persistence tag, although it only lists cron jobs. This tag error is fixed since Sprint 5.

The six categories cover 99.89% of the command sessions. Most of the 298 others (283) are a key injection that stopped before the key was written. Some points are worth knowing:

- **Login check is 43% of the sessions but almost no attackers.** 111,660 sessions come from only 45 IPs. Two IPs alone sent 32,963 and 24,590. Public reports describe the same pattern for Go-based SSH brute-forcers [8, 9].
- **SSH key backdoor** deletes existing keys and installs the attacker's key. The key comment `mdrfckr` is attributed to the Outlaw (Dota) botnet in public reports [5, 6, 7]. In the full data set this command appeared 63,977 times from 5,617 IPs.
- **Full takeover chain** adds a password change, a hardware check and the removal of competing malware. The 6,269 sessions use 3,097 different exact command sequences, because the new password is random each time.
- **Malware download or execution** is small but varied: 851 sessions in 71 families. Only 2,796 sessions (1.1%) download anything, from 30 servers. One server delivered the files of 2,539 takeover sessions (`docs/payloads_and_credentials.md`).
- **System reconnaissance** has 281 families, but 208 of them come from one IP. It picks 8 commands from a pool of about 22 in random order, so almost every session looks new.
- **Targeted search** uses `/ip cloud print` to check for a MikroTik router [10].

**Noise or interesting?** We treat login check, system reconnaissance and SSH key backdoor as background noise. They are 97% of the command sessions, each is a few scripts repeated thousands of times, and they stay the same over the period. We flag the full takeover chain, malware download or execution and the targeted search as interesting. They are under 3% of the command sessions, they change over time, and they show what the attacker wants with the machine. Anything that fits no category is flagged for reading.

### 3.3 Link to MITRE ATT&CK

The mapping is for orientation [4].

| Category | Techniques |
|:---|:---|
| Brute force, Login check | T1110 Brute Force, T1078.001 Valid Accounts: Default Accounts |
| System reconnaissance, Targeted search | T1082 System Information Discovery |
| SSH key backdoor | T1098.004 SSH Authorized Keys, T1222.002 File and Directory Permissions Modification, T1070.004 File Deletion |
| Full takeover chain | As SSH key backdoor, plus T1098 Account Manipulation and T1082 |
| Malware download or execution | T1105 Ingress Tool Transfer, T1059.004 Unix Shell, T1562.004 Disable or Modify System Firewall |

### 3.4 Interaction style and the bot-or-human criterion

The interaction style is the average time between two commands in a session.

| Style | Rule | Sessions |
|:---|:---|--:|
| Single command | One command, no gap to measure | 135,799 |
| Burst | Under 0.5 s | 116,505 |
| Fast | 0.5 to 2 s | 6,753 |
| Paced | 2 to 5 s | 619 |
| Slow | 5 s or more | 270 |

Slow does not mean human. We read all 46 slow sessions of the sample. 33 are SSH key backdoor or takeover scripts with pauses. 12 are one PuTTY installer script with a fixed 22 to 28 s between its four parts. One is our own manual test.

We therefore propose a stricter criterion. A session is a human candidate only if all four points hold:

1. at least 4 different commands,
2. 5 s or more between commands on average,
3. a correction that a script would not make (a typo followed by the corrected command) or an interactive editor (`nano`, `vi`),
4. no known bot signature and not one of our own IP addresses.

The criterion is not implemented in a script yet. We applied it by reading sessions. **Result:** among the sessions we examined, there is no session from an outside human attacker. The examined sessions are the 46 slow sessions of the sample and the 11 sessions that the analyzer flags in the full data set. Of the 11, two are our own tests from Austrian addresses. The other nine are one scripted recon script that was flagged because of an error in the analyzer's typo rule (fixed in Sprint 5). The 270 slow sessions of the full data set have not all been read, but 254 of them are takeover or SSH key backdoor scripts and 12 are the PuTTY installer. Published studies report the same order of magnitude: 0.09% and 0.10% interactive sessions [2, 3].

### 3.5 Activity type per source IP

The supervisor suggested the names scanner, bot, noisy automation and low-and-slow actor [1]. The rules are checked from the bottom of the table upwards. The thresholds were proposed on the 43-day sample and checked on the full data (84 days). High-volume is robust: with 100, 200 or 500 sessions as the limit, a few dozen IPs produce about half of all sessions. Low-and-slow depends on the day limit: 969 IPs at 5 days, 388 at 8, 18 at 15 and none at 30.

| Activity type | Rule | IPs | Share of IPs | Share of sessions |
|:---|:---|--:|--:|--:|
| Scanner | Only sessions without commands | not counted per IP | | |
| One-day visitor | Command sessions on exactly 1 day | 5,562 | 60.12% | 23.88% |
| Recurring bot node | Command sessions on 2 or more days | 3,176 | 34.33% | 18.08% |
| Low-and-slow | Active on 8 or more days, at most 5 sessions per active day | 388 | 4.19% | 5.13% |
| High-volume automation | 100 or more command sessions | 126 | 1.36% | 52.91% |

The data has 9,252 source IPs. **126 IPs (1.4%) produce 52.9% of all command sessions.** Counting sessions describes these few sources, counting IPs describes the many. 87.8% of the IPs show exactly one behavior category. The most common mix is SSH key backdoor together with the full takeover chain (899 IPs). Both use the same `mdrfckr` key, so we read them as two variants of one campaign.

---

## 4. Features

A feature is a measurable property of a session. The feature export (`scripts/ml_features.py`) wrote 26 columns per command session in Sprint 3. We checked them on the sample. **Four features carry almost all the information:** the masked command text, the number of commands, the time between commands and the intent tags.

### 4.1 Feature groups

| Group | Examples | Finding |
|:---|:---|:---|
| Command | masked command text (`behavior`), number of commands, longest command, intent tags (recon, download, execute, persistence and others), time between commands | `behavior` is the most useful single feature. 77,984 sessions reduce to 306 values. |
| Payload | download or execute flag, file name of the loader, comment of the injected SSH key | Partly present inside `behavior`. The download host is masked and would be the strongest campaign indicator. |
| Credential | login attempts, number of different passwords, the credential that succeeded | Not in the feature set yet. These belong to the IP level, because a command session always has exactly one successful login. |

The check on the sample showed three problems:

- The login counters `n_auth` and `n_auth_success` are constants and carry no information.
- `n_file_downloads` does not count downloads. It is above 0 in 12,229 SSH key backdoor sessions and only 209 malware sessions.
- Two intent tags were too broad: `crontab -l` set the persistence tag, and `ls /var/log` set the cleanup tag. Both are fixed since Sprint 5 (`scripts/test_rules.py`).

Credentials are the main gap. They are the only information we have for the 93% of sessions without commands and for all of Heralding. One credential (`root:3245gs5662d34`) was used by 5,308 IPs for 60,948 successful logins. The SSH key campaign has a similar size. Whether the two belong together is not measured yet.

### 4.2 Recommended additions

We recommended six new features instead of thirty. Items 1 to 4 are in the export since Sprint 4 (columns `cmd_words`, `first_cmd`, `download_urls`, `login_cred`):

1. command words without order (bag of words)
2. first command of the session
3. download host before masking, and whether it equals the source IP
4. successful credential of the session
5. login attempts and different passwords per IP
6. active days and sessions per active day (already done in `ml_profiles.py`)

We do not add country, ASN or time of day (they describe where bots are hosted, not what they do), command entropy, file hashes with an external lookup, or neural embeddings of commands.

### 4.3 What goes into the clustering

| Use | Features |
|:---|:---|
| Clustering input | Command words without order (bag of words), weighted with TF-IDF. Nothing else. |
| Describing the clusters afterwards | Number of commands, time between commands, client, intent tags, category, successful credential |
| Comparison target | Behavior category from chapter 3 |

The strict separation matters. If tags or client were input, the clusters would repeat them, and the comparison with our rules would prove nothing.

---

## Planned chapters

- 5. Clustering experiment (F2)
- 6. New behavior over time (F3)
- 7. Limits and recommendations

The results for chapters 5 and 6 are ready in `docs/clustering_evaluation.md`, sections 8 and 9.

---

## Sources

1. Recep Balıbey, e-mails of 2026-01-15 and 2026-01-26 and meeting of 2026-10-23 (class names, definition requirement, clustering task).
2. Shamsi et al., "Measuring and Clustering Network Attackers using Medium-Interaction Honeypots", 2022. https://arxiv.org/abs/2206.13614
3. Valeros, Sladić, Garcia, "Ghost Without Shell", 2026. https://arxiv.org/abs/2606.28006
4. MITRE ATT&CK. https://attack.mitre.org/
5. SANS Internet Storm Center diary on the `mdrfckr` key. https://isc.sans.edu/diary/32986
6. Kaspersky Securelist, Outlaw botnet. https://securelist.com/outlaw-botnet/116444/
7. Elastic Security Labs, Outlaw Linux malware. https://www.elastic.co/security-labs/outlaw-linux-malware
8. Write-up of a Go-based SSH botnet that sends `echo -e "\x6F\x6B"`. https://klavansec.substack.com/p/we-mapped-a-live-p2p-botnet-from
9. Flare, "Modern Golang SSH brute force malware". https://flare.io/learn/resources/blog/modern-golang-ssh-brute-force-malware
10. SANS Internet Storm Center diary on `/ip cloud print`. https://isc.sans.edu/diary/23762
