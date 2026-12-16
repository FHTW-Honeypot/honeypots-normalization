# Clustering Prototype: What the Clusters Mean and What They Do Not Show

InnoLab 3. Sections 1 to 7 interpret the first clustering run from Sprint 3 (`scripts/ml_cluster.py`, output in `scripts-out/ml/cluster_report.md`) and compare it with the rule-based behavior categories from [attacker_profiles.md](attacker_profiles.md). Section 8 is the Sprint 4 experiment (text-only clustering, sample and full data). Section 9 answers the Sprint 5 question: how much new behavior appears over time?

All numbers come from `scripts-out/ml/` and can be reproduced without the database:

```powershell
python scripts/ml_profiles.py     # reads the two CSV files, writes scripts-out/ml/profile_report.md
```

## 1. Short answer

1. The 12 K-Means clusters can all be named. In 10 of them more than 92% of the sessions belong to one behavior category. The exceptions are clusters 3 and 11.
2. The clustering found nothing that the rules do not already find. The largest group that the old intent tags left "unclassified" (the `echo` login checks, 51% of the sample) is found by the clustering, but a single rule finds it as well.
3. The reported agreement of 0.94 between clusters and rules is too optimistic. It is decided by three bot scripts. When every behavior family counts once, the agreement is 0.20 with the old intent profiles and 0.40 with the new categories.
4. The cluster quality score is weak (silhouette 0.13, negative for most values of k). With only 71 distinct behaviors in the training part there is very little to cluster.
5. One place where a similarity measure should help: a recon bot that picks 8 commands from a pool of about 22 in every session. Template matching sees 207 different "families" from one IP. Testing this is the experiment for Sprint 4.
6. **Update Sprint 4 and 5 (sections 8 and 9).** Clustering on the command words only, without rule tags, finds the rule categories again on the full data (agreement 0.91 on families). The value is lower for rare behavior (0.64 without one-session families). In the test period 99.3% of the sessions are known behavior. Really new behavior is 161 sessions from 10 IPs.

## 2. What was done

| Step | Choice | Reason |
|:---|:---|:---|
| Unit | One Cowrie session with at least one typed command | Only these sessions contain behavior. 3.4 million Cowrie sessions have no command. |
| Sample | Last 30% of command sessions by time: 77,984 sessions, 2026-02-17 to 2026-03-31 | Supervisor: start small, take a time-based part, not random rows. |
| Split | First 70% of the sample for training (54,588 sessions), last 30% for testing (23,396) | Random splits leak near-duplicates from the future into training. |
| De-duplication | Models are fitted on 71 behavior families, weighted by their number of sessions | 98% of sessions are exact duplicates. Without this, one bot script decides everything. |
| Features | 9 numbers (commands, duration, gap, repetition, logins, downloads), 7 intent flags, 10 SSH client shares, 15 text components (TF-IDF + SVD) | First attempt: everything that was available. |
| Algorithms | K-Means (k from 2 to 12, picked by silhouette) and DBSCAN | The supervisor asked for two well-known algorithms and named K-Means. DBSCAN is our second choice because it needs no k and marks rare behavior as outliers. |

## 3. The 12 clusters, named

Names were given by reading every family in `scripts-out/ml/family_clusters.csv`. "Category" is the rule-based category from `attacker_profiles.md`. Session counts are train and test together.

| Cluster | Sessions | Families | Name | Main category | Remark |
|---:|---:|---:|:---|:---|:---|
| 0 | 12,290 | 25 | SSH key injection (`mdrfckr` key) | SSH key backdoor | 99.6% one category. |
| 1 | 39,640 | 6 | `echo` login check, Go client | Login check | 99.8% one category. 51% of all sessions, from very few IPs. |
| 2 | 20,126 | 26 | Scripted system fingerprint (5 commands, `export PATH ...`) | System reconnaissance | Clean. |
| 3 | 775 | 19 | Key injection plus password change and inventory | Full takeover chain | Also contains one unrelated binary dropper family (87 sessions). |
| 4 | 76 | 3 | MikroTik, Telegram and SMS modem search | Targeted device and data search | Clean. |
| 5 | 378 | 6 | `uname -a` probe | System reconnaissance | Also contains five download-and-execute sessions. |
| 6 | 2,307 | 7 | One-command `uname` and `ssh -V` probes | System reconnaissance | Clean. |
| 7 | 163 | 12 | Download-and-execute loaders (`bins.sh`, `sshbins.sh`) | Malware download or execution | Clean. Most of it only appears in the test period. |
| 8 | 13 | 4 | Sessions from an OpenSSH client | System reconnaissance | Grouped by client, not by behavior. Contains our own manual test session. |
| 9 | 226 | 3 | `echo -n login_success`, paramiko client | Login check | Same behavior as cluster 1, split off because of the client. |
| 10 | 12 | 3 | Installer script pasted through PuTTY, 26 s between commands | Malware download or execution | Grouped by client and pace. |
| 11 | 1,978 | 192 | Everything else from Go clients | System reconnaissance (86%) | Catch-all: one-command probes, the shuffled recon script, installers and payload starters. |

Two observations:

- **Three small clusters are separated by the SSH client, not by the behavior.** Clusters 1 and 9 are the same behavior with a different client library. Clusters 8 and 10 collect sessions from OpenSSH and PuTTY clients. Together the three are 251 sessions. In the big clusters client and behavior go together, so we cannot say which one decided. We did not test this by removing the client columns. The Sprint 4 experiment does.
- **Cluster 11 is not a behavior.** It holds 192 of the 306 families, four categories, and both harmless probes and malware starters.

## 4. How good is the clustering?

| Check | Result | Meaning |
|:---|:---|:---|
| Silhouette at k = 12 | 0.13 | Weak. Values near 0 mean clusters overlap. |
| Silhouette for k = 3 to 9 | negative (-0.17 to 0.00) | For most k, families sit closer to another cluster than to their own. |
| Chosen k | 12, which is the upper limit of the search | The best score is at the edge of the search range, and larger k were never tried. 12 is where the search stopped, not a proven optimum. |
| DBSCAN | 8 clusters, but one of them contains K-Means clusters 0, 1, 2, 6 and 11 | With the automatic `eps` (11.3) DBSCAN merges the big groups. It is only useful as an outlier list (9 rare families). |
| PCA plot | Almost all families lie on one point, a few outliers stretch the axes | Not readable. `profile_overview.png` uses two real axes instead. |

Agreement with the rules (Adjusted Rand Index, 1 = same grouping, 0 = random):

| Comparison | ARI |
|:---|---:|
| Train sessions, K-Means vs. intent profiles (the value in `cluster_report.md`) | 0.94 |
| Train sessions, K-Means vs. behavior categories | 0.96 |
| Train families (71, each counted once), K-Means vs. intent profiles | 0.20 |
| Train families (71, each counted once), K-Means vs. behavior categories | 0.40 |

Why the first two numbers are misleading:

- Three families hold 48,874 of the 54,588 train sessions (89.5%). If these three land in three different clusters, the session-level score is already high.
- The 7 intent flags are part of the clustering input. Comparing the clusters with the same flags afterwards is partly circular.

## 5. What ML adds here, honestly

| Question | Answer from this run |
|:---|:---|
| Does clustering find the same groups as the rules? | For the big scripts yes, for the many small ones no (family-level ARI 0.20 to 0.40). |
| Does it find groups the rules miss? | No. No cluster contains a behavior that the six categories do not cover. |
| Does it flag new behavior over time? | 459 test sessions (2.0%) use a family not seen in training, 6 are far from every cluster. 207 of the 235 "new" families are the one recon bot that recombines known commands, so the real amount of new behavior is smaller. |
| Is the data suitable for more advanced ML? | Not as it is. 77,984 sessions reduce to 306 families, and 24 source IPs produce 55.6% of the sessions. |

This matches the supervisor's expectation from the meeting on 2026-10-23: the data has too many duplicates, and what was found so far can be classified with traditional analysis. It is a result, not a failure: the rule baseline covers 99.95% of the sample with six categories.

## 6. Known weaknesses of the prototype

1. The sample is 6 weeks. The full command data set (259,946 sessions, 2026-01-07 to 2026-03-31) has not been clustered yet. **Done in Sprint 4 (section 8).** The full export has 652 behavior families.
2. Rule tags and SSH client are part of the features (see section 4). **Removed in the text-only run (section 8).**
3. The family key needs an exact match of the masked commands. The recon bot from one IP that recombines its commands in every session creates 207 families.
4. The k search stops at 12 and the silhouette is computed without the session weights. The text-only run searches k from 2 to 30.
5. Two errors in the intent tags of `db_analyzer.py` affect the comparison: `crontab -l` (listing cron jobs) counts as persistence, and `ls /var/log` counts as cleanup. `ml_profiles.py` works around the first one. **Fixed in Sprint 5** together with a typo rule that was too loose. `python scripts/test_rules.py` checks the three fixes.

## 7. Next experiment (Sprint 4)

Done, see section 8. The plan was:

One focused change instead of many: **cluster on the command words only (bag of words), without rule tags or client.**

- Input: bag of command words per family (TF-IDF), nothing else.
- Run K-Means with k from 2 to 30 and DBSCAN on the same input.
- Report on family level: silhouette, ARI against the behavior categories, purity per cluster, and how many of the "new" test families are close to a known cluster.
- One readable plot of the new clusters, colored by category.

Possible outcomes, both are usable results:

- The text-only clusters match the categories: the rules are confirmed by a method that did not know them.
- They do not match: clustering groups by tool or script, not by intent, and is a second view next to the rules.

*Clusters are groups of similar behavior. They are not proof that the same actor is behind them.*

## 8. Sprint 4: clustering on the command words only

Re-create: `python scripts/ml_text_cluster.py --features scripts-out/ml_full/session_features.csv --out scripts-out/ml_full` (CSV only, about 1 minute). Report: `scripts-out/ml_full/text_cluster_report.md`. The same script on the Sprint 3 sample writes `scripts-out/ml_text/`.

What changed compared with Sprint 3:

- **Input:** only the command words (TF-IDF). No rule tags, no SSH client, no timing. The clusters cannot copy the rules.
- **Unit:** a word family = all sessions with the same set of command words, order ignored. A bot that only reorders its commands stays one family.
- **Data:** the whole command data set, not the 6-week sample. Same 70/30 time split.
- **Search:** k from 2 to 30, cosine distance for silhouette and DBSCAN.

| | Sprint 3 prototype (sample) | Text-only, sample | Text-only, full data |
|:---|---:|---:|---:|
| Sessions | 77,984 | 77,984 | 259,946 |
| Families in training | 71 | 70 | 466 |
| Best k (by silhouette) | 12 (edge of search) | 19 | 7 |
| Silhouette | 0.13 | 0.29 | 0.46 |
| ARI vs. categories, families counted once | 0.40 | 0.23 | **0.91** |
| ARI vs. categories, sessions | 0.96 | 0.95 | 0.67 |

On the full data the text-only clusters find the rule categories again: 6 of 7 clusters have at least 90% family purity, homogeneity is 0.83 and completeness 0.80. The method did not know the rules, so this confirms the categories for the large scripts.

**Caveat: the 0.91 is inflated by one script.** 330 of the 466 training families have a single session. Cluster 0 holds 211 of them. They are all one script (`useradd` with an `openssl passwd` password that is new in every session), so every run creates a new family. When families with one session are left out, the agreement drops:

| Families used | Families | ARI vs. categories |
|:---|---:|---:|
| All training families | 466 | 0.91 |
| Families with at least 2 sessions | 136 | 0.64 |
| Families with at least 5 sessions | 90 | 0.44 |

So the clusters agree with the rules on the large, repeated scripts and less on rare behavior. On the 6-week sample the family score is only 0.23, because there are just 70 training families and the best k (19) splits them into small groups.

The 7 clusters on the full data:

| Cluster | Families | Sessions | Content | Main category |
|---:|---:|---:|:---|:---|
| 0 | 211 | 211 | `useradd` script with a random password per session | SSH key backdoor |
| 1 | 118 | 51,102 | Key injection script (`chattr`, `.ssh`, `authorized_keys`) and its takeover variants | SSH key backdoor by sessions, full takeover chain by families (115 of 118) |
| 2 | 29 | 36,304 | Scripted system fingerprint (`nproc`, `/proc/cpuinfo`, `export PATH`) | System reconnaissance |
| 3 | 3 | 313 | `ssh -V` and `hostname` probes | System reconnaissance |
| 4 | 19 | 66 | Download, `chmod +x`, execute | Malware download or execution |
| 5 | 61 | 93,941 | Short commands (`echo`, `ls`, `uname`, `whoami`) | Catch-all: 6 categories, 48% family purity |
| 6 | 25 | 25 | Payload sent through `/dev/tcp` (UPX packed ELF) | Malware download or execution |

Cluster 5 is the weak spot: the `echo` login check and short recon commands share the same few words, so the word bag cannot separate them. The rules separate them by the exact command.

DBSCAN (eps 0.5) gives 10 clusters with ARI 0.95 on the clustered families, but it leaves 64 families with 124,677 sessions as noise. It is useful as an outlier list, not as the main grouping.

For comparison, the Sprint 3 feature set (with rule tags) on the full data reaches silhouette 0.67 at k = 12 and ARI 0.85 on families (`scripts-out/ml_full/cluster_report.md`). This is not a fair comparison, because the rule tags are part of the input.

## 9. Sprint 5: how much new behavior appears over time?

Question: if we learn the known behavior from the first 70% of the sessions, how much of the test period (2026-02-17 to 2026-03-31, 77,984 sessions) is new? Every test family is put into one of four classes:

| Class | Rule | Test sessions | Share | Families | IPs |
|:---|:---|---:|---:|---:|---:|
| Known behavior | same set of command words seen in training | 77,438 | 99.30% | 69 | 4,844 |
| New mix of known words | new set, but every word known | 51 | 0.07% | 44 | 20 |
| Variant of known behavior | new words, cosine similarity to the closest known family >= 0.5 | 334 | 0.43% | 170 | 21 |
| Really new | new words, similarity < 0.5 | 161 | 0.21% | 48 | 10 |

The threshold 0.5 is our choice, not a standard value. It is documented in [methods.md](methods.md).

What is really new:

| Sessions | IPs | First seen | Behavior |
|---:|---:|:---|:---|
| 69 | 2 | 2026-03-08 | Structured recon with `echo` separators between the outputs (`hostname`, `uname -a`, `whoami`, `ps aux`, `netstat`) |
| 42 | 4 | 2026-02-25 | Execution test: write `uname -a` into a file `monaco`, make it executable and run it |
| 4 | 2 | 2026-03-03 | Virtual machine check (`dmidecode`, `dmesg \| grep irtual`, `lspci`). This looks for signs of a sandbox or honeypot. |
| 2 | 1 | 2026-02-22 | Download an `x86` binary, run it, then delete everything in `/tmp` |
| 1 each | 1 | 2026-03-01 and 02 | The recon bot from section 1 with a new command from its pool |

New behavior is concentrated in two categories: system reconnaissance (299 of the 546 test sessions that are not known behavior) and malware download or execution (210). The login check and the SSH key backdoor show almost nothing new.

New word families per week:

| Week (Monday) | 01-05 | 01-12 | 01-19 | 01-26 | 02-02 | 02-09 | 02-16 | 02-23 | 03-02 | 03-09 | 03-16 | 03-23 | 03-30 |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| New families | 89 | 232 | 47 | 31 | 25 | 35 | 32 | 96 | 130 | 6 | 3 | 1 | 1 |
| All command sessions | 26,657 | 60,357 | 16,604 | 12,829 | 16,872 | 39,262 | 57,686 | 11,472 | 6,041 | 6,362 | 4,381 | 1,107 | 316 |

- The first weeks always look new, because nothing is known yet.
- The peak in the weeks of 02-23 and 03-02 is 226 new families with only 384 sessions together. 213 of them are system reconnaissance, and 208 of these come from one source IP: the recon bot that picks other commands from its pool. These are many small variants, not new campaigns.
- After mid-March almost nothing new appears, but the number of command sessions also falls to a few hundred per week. The end of the command data is explained in [attacker_profiles.md](attacker_profiles.md), section 6.

Answer to the Sprint 5 question: **the attack behavior on our honeypots is very stable.** 99.3% of the test sessions repeat known behavior. Really new behavior is rare (161 sessions, 10 IPs), and the clearest example is a bot that checks whether it is inside a virtual machine.

## 10. Sprint 6: Sensitivity analysis of novelty detection

The similarity threshold of 0.5 was chosen manually in Sprint 5. To evaluate its influence on novelty detection, we tested seven thresholds between 0.2 and 0.8 using the existing similarity scores of the 77,984 test sessions.

| Threshold | Really new families | Really new sessions | Share of test sessions |
|---:|---:|---:|---:|
| 0.2 | 0 | 0 | 0.000% |
| 0.3 | 0 | 0 | 0.000% |
| 0.4 | 1 | 4 | 0.005% |
| 0.5 | 48 | 161 | 0.206% |
| 0.6 | 179 | 294 | 0.377% |
| 0.7 | 198 | 326 | 0.418% |
| 0.8 | 202 | 355 | 0.455% |

![Sensitivity of novelty detection](../scripts-out/ml_full/sensitivity_plot.png)

The number of sessions classified as really new increases with the threshold. However, the share remains below 0.5% for all tested thresholds. This supports our previous conclusion that new behavior is rare in the analyzed dataset.

The analysis does not prove that 0.5 is the optimal threshold, but shows that the main conclusion remains stable across the tested range.

Reproduce the results:

`python scripts/ml_sensitivity_analysis.py`