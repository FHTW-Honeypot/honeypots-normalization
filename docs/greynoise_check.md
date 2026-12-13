# GreyNoise check of the top IPs (Sprint 4)

**Question:** do outside threat-intelligence sources agree with our rule-based behavior categories?
**Answer:** they can neither confirm nor contradict them, because GreyNoise only reports the last 90 days and our command data is from February and March 2026.

## Method

- Sample: 30 IPs from the Sprint 3 sample (February 17 to March 31, 2026), 5 typical IPs for each of the 6 behavior categories.
- Lookup: GreyNoise Community API, `https://api.greynoise.io/v3/community/<ip>`, on 2026-12-13, without an account.
- Fields used (definitions from the GreyNoise documentation, links below):

| Field | Meaning |
|---|---|
| `noise` | true = the IP was observed scanning the internet in the last 90 days |
| `riot` | true = the IP belongs to a known business service (CDN, DNS, SaaS), so it is probably harmless |
| `classification` | GreyNoise verdict: benign, unknown or malicious |
| `last_seen` | last day the IP was seen by the GreyNoise sensors |

The full table with all 30 IPs is in `5. sem/Sprint4_Material/GreyNoise_Top_IPs.xlsx`.

## Result

| Category (our rule) | Checked | Seen by GreyNoise (last 90 days) | Not seen | Not checked |
|---|---:|---:|---:|---:|
| Targeted device and data search | 5 | 0 | 5 | 0 |
| Full takeover chain | 5 | 1 (malicious) | 4 | 0 |
| SSH key backdoor | 5 | 0 | 5 | 0 |
| Malware download or execution | 5 | 0 | 5 | 0 |
| Login check (echo probe) | 3 | 0 | 3 | 2 |
| System reconnaissance | 0 | 0 | 0 | 5 |
| **Total** | **23** | **1** | **22** | **7** |

- **114.98.230.202** (full takeover chain in our data) is still active: GreyNoise says `noise = true`, `classification = malicious`, last seen 2026-12-13. This fits our label, but one IP is no proof.
- The other 22 checked IPs have no GreyNoise record in the last 90 days and are not business services (`riot = false`).
- After 23 lookups the API answered with a rate-limit message (`"plan": "Community", "rate_limit": "25-W"`). The remaining 7 IPs are marked "not checked" in the table.

## What this means

1. **No contradiction.** None of the 30 IPs is a known business service, and the only IP with a verdict is rated malicious.
2. **No confirmation either.** Most attacker IPs are short-lived (cloud servers, infected home routers). Nine to ten months after our sessions, GreyNoise has simply not seen them again. "Not observed" does not mean "harmless".
3. **Lesson for the method.** Threat intelligence lookups must be done close to the time of the attack. For a future run of the project, the lookup should be part of the daily pipeline, not a later check.

## Open item

- The 7 unchecked IPs can be looked up with a free GreyNoise account. The documentation says a free account with a business email gets an API key and 50 lookups per week, and free-mail accounts (Gmail and similar) get no API key. The website (Visualizer) also shows tags for each IP.

## Sources

- GreyNoise, Using the GreyNoise Community API: https://docs.greynoise.io/docs/using-the-greynoise-community-api (field `noise`, 90-day window, free tier quota)
- GreyNoise, Community API response: https://docs.greynoise.io/docs/community-response (fields `riot`, `classification`, `last_seen`)
- GreyNoise, Business Services Intelligence (RIOT): https://docs.greynoise.io/docs/riot-data
