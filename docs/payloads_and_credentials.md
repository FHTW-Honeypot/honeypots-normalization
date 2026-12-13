# Payloads and Credentials

InnoLab 3, Sprint 5. This document answers two questions about the Cowrie command sessions: which files do the bots download and from where, and which credentials did they use to get in?

- Numbers: `scripts-out/ml_full/payload_credential_report.md`
- Re-create: `python scripts/ml_payloads.py --dir scripts-out/ml_full` (reads the CSV export only, a few seconds)
- Data: all 259,946 Cowrie command sessions, 2026-01-07 to 2026-03-31, 9,252 source IPs
- URLs come from the typed commands and from Cowrie's file download events. Files are identified by their SHA-256 hash.

## 1. Short answer

1. **Downloads are rare.** 2,796 of 259,946 command sessions (1.1%) contain a download. They come from only 34 source IPs. Cowrie really fetched a file in 470 sessions, and these are 28 distinct files.
2. **One server dominates.** `47.105.158.116` delivered three files (`ns1.jpg`, `ns3.jpg`, `oto`) in 2,539 sessions from 2 source IPs between 22 January and 8 February 2026. All of these sessions are full takeover chains. The file names end in `.jpg`, but they are fetched and handled by a takeover script, not shown as pictures.
3. **Each server belongs to one bot.** 25 of 30 download servers appear with a single source IP. In 24 download sessions (0.9%) the bot downloads from its own IP address, so the attacking machine also hosts the payload.
4. **Almost every command session logged in as `root`** (99.98%, all but 58 sessions). The sessions used 42,757 different username and password pairs. The most common ones are default and weak passwords (`password`, `admin`, `12345`, `qwerty`). The ten most common pairs opened 10.3% of the sessions.
5. A login in our data only shows which credential a bot tried and the honeypot accepted. It does not show that the password works on real servers.

## 2. Download servers

The eight most used servers. Full list in the report.

| Server | Sessions | Source IPs | Files | First seen | Last seen | File names | Category |
|:---|---:|---:|---:|:---|:---|:---|:---|
| `47.105.158.116` | 2,539 | 2 | 3 | 2026-01-22 | 2026-02-08 | `ns1.jpg`, `ns3.jpg`, `oto` | Full takeover chain |
| `88.214.20.14` | 134 | 3 | 2 | 2026-03-08 | 2026-03-21 | `sshbins.sh`, `bins.sh` | Malware download or execution |
| `195.24.237.39` | 28 | 2 | 1 | 2026-01-11 | 2026-01-12 | `skid.sh` | Malware download or execution |
| `195.20.19.212` | 16 | 1 | 2 | 2026-01-08 | 2026-02-19 | `p.txt`, `r.txt` | Malware download or execution |
| `87.121.84.11` | 16 | 2 | 1 | 2026-02-09 | 2026-02-09 | `cnd.sh` | Malware download or execution |
| `$server_ip` | 12 | 4 | 4 | 2026-02-21 | 2026-02-28 | `vox.txt`, `vos.txt`, `p.txt` | Malware download or execution |
| `88.214.20.143` | 12 | 1 | 1 | 2026-03-21 | 2026-03-26 | `sshbins.sh` | Malware download or execution |
| `82.221.139.173` | 9 | 1 | 2 | 2026-01-10 | 2026-01-19 | `ssh.sh`, `wgain.sh` | Malware download or execution |

What the table shows:

- **Servers are short-lived.** Most servers appear only on one or a few days. This matches the GreyNoise result ([greynoise_check.md](greynoise_check.md)): attacker infrastructure changes quickly.
- **`sshbins.sh` moved to a neighbour address.** The same loader name came from `88.214.20.14` until 21 March and from `88.214.20.143` from 21 March. This looks like one campaign that moved within one network. It is a guess from the names and addresses, not a proof.
- **`$server_ip` is not a server.** The bot sent a shell variable that was never filled in, so the real address is unknown.
- **Download servers are attacker infrastructure**, and many are probably offline today. We did not contact them.

## 3. Loader files

| File name | Sessions | Source IPs | Servers | Fetched by Cowrie |
|:---|---:|---:|---:|:---|
| `oto`, `ns1.jpg`, `ns3.jpg` | 2,539 | 2 | 1 | yes |
| `sshbins.sh` | 118 | 3 | 2 | yes |
| `skid.sh` | 28 | 2 | 1 | yes |
| `p.txt`, `r.txt` | 28 | 4 | 5 | yes |
| `bins.sh` | 28 | 1 | 1 | no |
| `linux` | 16 | 13 | 14 | no |
| `cnd.sh` | 16 | 2 | 1 | yes |

Most loaders are shell scripts (`.sh`) with generic names. `linux` is the opposite case: the same name comes from 14 different servers and 13 source IPs, but Cowrie never fetched it, so we cannot say whether it is the same file.

## 4. Credentials that opened a command session

| Username:password | Sessions | Source IPs | Main category |
|:---|---:|---:|:---|
| `root:password` | 3,561 | 2,152 | System reconnaissance 98% |
| `root:admin` | 3,200 | 1,811 | System reconnaissance 85% |
| `root:12345` | 2,941 | 1,864 | System reconnaissance 99% |
| `root:qwerty` | 2,734 | 1,796 | System reconnaissance 99% |
| `root:12345678` | 2,675 | 1,692 | System reconnaissance 98% |
| `root:1234` | 2,604 | 1,643 | System reconnaissance 98% |
| `root:123456789` | 2,534 | 1,690 | System reconnaissance 99% |
| `root:root123` | 2,318 | 1,565 | System reconnaissance 99% |
| `root:123` | 2,218 | 1,492 | System reconnaissance 98% |
| `root:111111` | 1,930 | 1,361 | System reconnaissance 98% |

What the table shows:

- **The common passwords are used by recon bots.** Each of the top pairs comes from more than 1,000 source IPs, and almost all of these sessions only look around. The bots work through the same short list of default passwords.
- **The large script groups spread their passwords.** The login check (111,660 sessions) used 33,508 different pairs, and its most common pair opened only 15 sessions. The SSH key backdoor (61,008 sessions) used 8,180 pairs. This is why there are 42,757 distinct pairs in total.
- **Small groups reuse one password.** All 266 targeted search sessions used `root:admin`. In the malware group, 319 of 851 sessions logged in with an empty password.
- **Almost only `root`.** 58 sessions used another username (`phil` 53, `admin` 4, `test` 1).

## 5. Link to the behavior categories

- Every download server serves exactly one behavior category. All download sessions fall into two categories: "Full takeover chain" (2,539 sessions) and "Malware download or execution" (257 sessions), see [attacker_profiles.md](attacker_profiles.md).
- This answers item 3 of the feature recommendations in [feature_catalog.md](feature_catalog.md): the download host is now extracted, and we check whether it equals the source IP. It does in 24 sessions.

## 6. Limits

1. **No payload analysis.** We know names, URLs and hashes, but we did not run or inspect the files. Looking up the 28 hashes in a malware database is possible future work.
2. **Only command sessions.** Credentials of failed logins and of sessions without commands are not part of the export.
3. **Downloads that Cowrie did not fetch** (for example a server that was already offline) only have a URL and no hash.
4. **No attribution.** The same file name or server across IPs is a link between sessions, not proof of one actor.
