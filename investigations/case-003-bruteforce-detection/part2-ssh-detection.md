# SECURITY INVESTIGATION REPORT

**Case ID:** SOC-CASE-003 (Part 2 of 2)
**Title:** SSH Brute Force Attack — Detection Threshold and Correlation Rule Analysis
**Analyst:** Junior SOC Analyst
**Date:** December 22, 2026
**Status:** Closed
**Final Classification:** Attack Successful — Detected by a Layered Set of Correlation Rules, No Automatic Response
**SIEM:** Wazuh 4.14

---

## 1. Executive Summary

Following the unsuccessful RDP brute force attempt documented in Part 1 (blocked by Network Level Authentication), this investigation simulated a brute force attack against the SSH service (TCP port 22) of the Wazuh manager itself, using a dedicated low-privilege test account.

Unlike the RDP test, the SSH attack **succeeded**: a Kali Linux attacker correctly guessed the test account's password. The investigation's focus then shifted from "can the attack succeed" to "how reliably, and at what volume, does the SIEM detect it."

Two attack runs were performed. The first, with a short wordlist (5 passwords, 4 wrong attempts), generated individual low-level alerts for each failed and successful login but **did not trigger any correlation rule**. The second run, with an extended wordlist (26 passwords, 25 wrong attempts), triggered **three escalating correlation alerts**: rule 5551 and rule 5763 (both level 10), followed by rule 40112 (level 12, *"Multiple authentication failures followed by a success"*), mapped to MITRE ATT&CK techniques T1110 (Brute Force) and T1078 (Valid Accounts).

This demonstrates that Wazuh's SSH detection is frequency-based and layered: a small number of failed attempts is logged but not correlated into a high-severity alert, while a larger, sustained attempt escalates through multiple correlation rules before reaching the highest-severity alert. This has direct implications for tuning and for understanding detection blind spots.

## 2. Objective

- Simulate a brute force attack against SSH using a dedicated test account, without touching production or administrative credentials.
- Determine whether and how Wazuh detects the attack at the individual-event level versus the correlated/aggregate level.
- Identify the detection threshold and map the finding to MITRE ATT&CK.

## 3. Lab Setup

| Component | Configuration |
|---|---|
| Target | Wazuh manager VM (`soc-wazuh`), Ubuntu Server 24.04, IP `192.168.1.150` |
| Target hardening (pre-existing) | `PermitRootLogin no`, `PasswordAuthentication no` globally, enforced via `/etc/ssh/sshd_config.d/00-hardening.conf` (first-match-wins over a conflicting `50-cloud-init.conf`) |
| Test account | `labtest`, created specifically for this test, no administrative privileges |
| Controlled exception | `/etc/ssh/sshd_config.d/01-labtest-exception.conf`: `Match User labtest` / `PasswordAuthentication yes`, scoped to this single account only |
| Attacker | Kali Linux VM, IP `192.168.1.88`, same LAN segment (bridged network) as the target — no isolation was required for this test, as the Wazuh manager already sits on this trusted lab network |
| Administrator (manual validation) | Admin workstation, IP `192.168.1.73` — distinct from the attacker's IP, so manual test logins can be told apart from the simulated attack in the logs |
| Tool | Hydra v9.7, SSH module |

Rationale for the account and network setup is documented so that the exception can be clearly identified as a controlled, reversible lab condition rather than a weakening of the server's actual hardening. Both the test account and the SSH exception were removed at the end of the investigation (Section 11).

## 4. Attack Timeline and Results

### 4.1 Validation — Manual Login

```
17:44:58 UTC — ssh labtest@192.168.1.150 (manual test, from admin workstation 192.168.1.73)
```

Result: Wazuh rule **5715** *"sshd: authentication success"* (level 3). Confirms the account and the targeted exception work as expected before the automated attack, and establishes a baseline source IP (192.168.1.73) distinct from the attacker's.

### 4.2 Attack Run 1 — Short Wordlist (Below Threshold)

```bash
hydra -l labtest -P passwords.txt ssh://192.168.1.150
```

Wordlist: 5 passwords (4 incorrect, 1 correct — `Password123`).

Result: `1 of 1 target successfully completed, 1 valid password found`.

![Hydra successful SSH brute force - Run 1, short wordlist](screenshots/CASE003-01-Hydra-SSH-Run1-Terminal.png)

Wazuh alerts generated (17:52:40–17:52:42 UTC):

| Rule ID | Description | Level | Count |
|---|---|---|---|
| 5503 | PAM: User login failed | 5 | 3 |
| 5760 | sshd: authentication failed | 5 | 4 |
| 5715 | sshd: authentication success | 3 | 1 |
| 5501 / 5502 | PAM: Login session opened/closed | 3 | — |

**No correlation rule fired.** Each failed attempt was logged and alerted individually at level 5, but the volume (4 failures) did not reach the threshold required for a correlated, higher-severity detection.

The raw `auth.log` entries confirm the sequence at the system level, including Hydra's parallel connections (`-t` default tasks) completing out of order:

![Raw auth.log entries for Run 1, showing concurrent failed and accepted attempts](screenshots/CASE003-02-Auth-Log-Run1-Raw.png)

Filtering `auth.log` for `Accepted`/`Failed password` lines also confirms the source IP distinction described in Section 3: the manual validation login came from `192.168.1.73` (the admin workstation), while all of Hydra's attempts came from `192.168.1.88` (Kali):

![auth.log filtered for Accepted/Failed password, showing the two distinct source IPs](screenshots/CASE003-03-Auth-Log-Grep-Source-IPs.png)

An early attempt to query Wazuh alerts by `data.srcuser` returned only session-open events, not the failed-login alerts — a useful reminder that different Wazuh decoders populate different fields for the same logical event (failed attempts are not reliably tagged under `srcuser`):

![jq query on data.srcuser, showing only session-opened events — a decoder field mismatch](screenshots/CASE003-04-Jq-Srcuser-Field-Limitation.png)

A broader query (matching `labtest` anywhere in the raw log) gives the complete Run 1 timeline, from account creation through the manual validation login to the end of Run 1:

![Full alert timeline for Run 1, from account setup through the successful brute-force attempt](screenshots/CASE003-05-Jq-Timeline-Run1-Only.png)

### 4.3 Attack Run 2 — Extended Wordlist (Above Threshold)

A longer wordlist (25 incorrect passwords + the correct one, 26 total attempts) was used to test whether a larger attack volume would cross the detection threshold:

```bash
for i in $(seq 1 25); do echo "wrong$i"; done > passwords_long.txt
echo "Password123" >> passwords_long.txt
hydra -l labtest -P passwords_long.txt ssh://192.168.1.150
```

This time, three correlation-level alerts fired in quick succession (18:08:31–18:08:33 UTC), in addition to the individual 5760/5503 failure alerts:

| Rule ID | Description | Level | Notes |
|---|---|---|---|
| 5551 | PAM: Multiple failed logins in a small period of time | **10** | Fired first, at 18:08:31 UTC, once enough PAM-level failures accumulated |
| 5763 | sshd: brute force trying to get access to the system. Authentication failed. | **10** | Fired at 18:08:33 UTC, specific to repeated sshd authentication failures |
| **40112** | **Multiple authentication failures followed by a success** | **12** | Fired at 18:08:33 UTC, the moment a valid login followed the failure cluster |

Full detail of the final, highest-severity alert:

| Field | Value |
|---|---|
| Rule ID | 40112 |
| Description | Multiple authentication failures followed by a success |
| Level | **12** |
| Rule groups | syslog, attacks |
| MITRE ATT&CK | T1110 (Brute Force), T1078 (Valid Accounts) |
| Source IP | 192.168.1.88 (Kali attacker) |
| Target user | labtest |
| Timestamp | 2026-12-22 19:08:33 (CET) / 18:08:33 UTC |
| Fired times | 1 |

![Wazuh alert detail for rule 40112: MITRE mapping, source IP, target user, level 12](screenshots/CASE003-10-Wazuh-Alert-Detail-Rule40112.png)

The two intermediate correlation alerts, queried via `rule.groups: "authentication_failures"`:

![Wazuh Discover showing rules 5763 and 5551, both level 10, firing before the final correlation alert](screenshots/CASE003-09-Wazuh-Discover-Correlation-Rules-5763-5551.png)

The individual-level failure alerts (5760/5503) across both runs — 46 hits in total, visibly clustered around the two attack windows:

![Wazuh Discover showing rule 5760/5503 hits clustered at the two attack timestamps](screenshots/CASE003-07-Wazuh-Discover-Rule5760-5503.png)

All successful SSH authentications (rule 5715) in the test window — including the admin's own manual logins and both of `labtest`'s successes (manual validation and Run 1):

![Wazuh Discover showing all rule 5715 successes in the window](screenshots/CASE003-08-Wazuh-Discover-Rule5715-Successes.png)

A notable detail: failed-login alerts (rule 5760) continued for a few seconds **after** rule 40112 had already fired. This is because Hydra was run without the `-f` flag (stop on first valid password found); its remaining parallel tasks kept testing the rest of the wordlist even after a valid credential had already been identified by another task. The complete, final timeline (Run 1 through Run 2 and the correlation alert) is shown below:

![Full alert timeline, Run 1 through Run 2, including the escalation to rule 40112 and trailing failures](screenshots/CASE003-06-Jq-Timeline-Full-With-Rule40112.png)

**Active response check:** `active-responses.log` is empty and no `<active-response>` block referencing rule 40112, 5763, 5551, or any authentication-failure rule group is configured in `ossec.conf`. **No automatic action was taken** against the attacking IP (192.168.1.88): the attack was detected and correctly classified through three escalating alerts, but never blocked.

## 5. Analysis

| Run | Failed attempts | Correlation rules fired | Max alert level |
|---|---|---|---|
| 1 | 4 | None | 5 |
| 2 | 25 | 5551 → 5763 → **40112** | **12** |

The comparison between the two runs isolates Wazuh's **detection threshold**, and Run 2 reveals that detection is not a single on/off trigger but a **three-tier escalation**:

1. **Level 5** (rules 5760/5503) — every individual failed attempt, regardless of volume. This is background noise in both runs: a single mistyped password looks identical to one attempt of a brute-force attack at this level.
2. **Level 10** (rules 5551, 5763) — two independent correlation rules recognizing "many failures in a short window," one from the PAM log path and one from the sshd-specific log path. Neither requires a subsequent success to fire.
3. **Level 12** (rule 40112) — the highest-severity alert, requiring the specific pattern of failures *followed by* a success. This is the one alert that confirms the attacker didn't just try repeatedly, but actually got in.

Run 1's 4 failures were not enough to cross even the level-10 threshold. Run 2's 25 failures crossed all three tiers within about two seconds of each other.

This is a meaningful distinction for a SOC analyst: level 5 alerts of this kind are common background noise and are unlikely to be triaged individually. Level 10 alerts are a legitimate early warning, even without a confirmed compromise. Level 12 (rule 40112) is the one that should drive immediate action, since it confirms the attacker succeeded. Understanding this layering is necessary both for triage (knowing which alert represents the real finding) and for tuning (knowing what volume of malicious activity would go undetected by the correlation rules entirely).

## 6. MITRE ATT&CK Mapping

| Technique | ID | Notes |
|---|---|---|
| Brute Force | T1110 | The repeated password-guessing attempts across both runs |
| Valid Accounts | T1078 | The attacker obtained and could have used a valid credential (`labtest` / `Password123`) after the successful guess |

## 7. Findings

1. SSH brute force against a hardened server succeeded against a test account configured with a weak, predictable password — the account was deliberately set up this way for the test.
2. Individual failed authentication attempts are logged and alerted (rules 5503/5760) regardless of volume, but at a low severity level (5).
3. Wazuh escalates sustained brute-force activity through two independent level-10 correlation rules (5551, 5763) before reaching the level-12 "failures followed by success" rule (40112). 4 failures triggered none of the three; 25 triggered all three within about two seconds.
4. The exact numeric threshold for each correlation rule was not isolated precisely in this test (it lies somewhere between 4 and 25 failures); a follow-up test with a stepped wordlist size could pinpoint each one.
5. The targeted SSH hardening exception (`Match User labtest`) did not weaken the server's overall posture: `PermitRootLogin no` and password authentication for all other accounts remained enforced throughout the test.
6. No active response is configured for rule 40112, 5763, 5551, or any authentication-failure rule group: the attack was detected and correctly classified, but no automatic action (e.g. blocking the attacking IP) followed. Detection and response are currently two separate, disconnected capabilities in this lab.
7. Separating the test's administrative access (192.168.1.73) from the simulated attacker's IP (192.168.1.88) made it straightforward to distinguish legitimate validation activity from the attack itself in the logs — a practice worth repeating in future tests.

## 8. Analyst Conclusion

The SSH brute force attack succeeded against a deliberately weak test account, and Wazuh detected it through a layered set of correlation rules rather than a single trigger. A low-volume attempt (4 failures) produced only background-noise-level alerts and would likely be missed in a triage queue. A higher-volume attempt (25 failures) escalated cleanly through two level-10 warnings into a definitive level-12 alert, correctly mapped to the relevant MITRE techniques. However, detection was not followed by any automatic containment: the attacking IP remained free to continue, retry, or pivot after all three alerts fired.

**Final Classification: ATTACK SUCCESSFUL — DETECTED THROUGH A THREE-TIER CORRELATION ESCALATION (5551 → 5763 → 40112), NO AUTOMATIC RESPONSE**

**Recommended Disposition:**
- Document the approximate detection thresholds for the level-10 and level-12 SSH brute-force rules as a known detection gap for low-and-slow attacks.
- Consider a custom rule to flag a smaller number of failed attempts (e.g. 3–5) followed by a success, as an earlier-warning indicator even below the current level-10 thresholds.
- Configure active response (e.g. `firewall-drop`) for rule 40112 at minimum, and consider it for 5551/5763 as well, so that a detected brute-force pattern is automatically followed by blocking the source IP — closing the current gap between detection and response.

## 9. Lessons Learned

- Testing a detection rule requires testing its edges, not just its presence: a single successful trigger does not describe the rule's actual sensitivity, and a "detected" verdict can hide several layers of escalation worth documenting separately.
- Low-severity, high-volume background alerts (level 5), early-warning correlation alerts (level 10), and rare, high-severity confirmed-compromise alerts (level 12) serve different purposes in a SOC workflow; distinguishing all three is a core triage skill, not just telling "noise" from "signal."
- A scoped, reversible configuration exception (`Match User`) is the correct way to create a controlled test condition without weakening the system's real security posture — the same principle used in Part 1 when confirming NLA's role, applied here in reverse (creating a deliberate exception rather than confirming an existing control).
- Using a distinct, known source IP for manual/administrative test actions makes it possible to cleanly separate "me testing" from "the simulated attacker" in the evidence, which matters for an investigation report's credibility.
- A tool's own flags change the evidence it leaves behind: Hydra without `-f` kept attacking after already finding a valid password, producing failed-login alerts that trail the success — worth noting before concluding that failures after a success indicate a second, separate attacker.

## 10. Evidence Collected

| Evidence ID | Description |
|---|---|
| CASE003-01 | Hydra terminal output, Run 1 (short wordlist, valid password found) |
| CASE003-02 | Raw `auth.log` entries for Run 1 (concurrent failed/accepted attempts) |
| CASE003-03 | `auth.log` filtered for Accepted/Failed password, showing the two distinct source IPs |
| CASE003-04 | `jq` query on `data.srcuser`, illustrating a decoder field limitation |
| CASE003-05 | Full alert timeline for Run 1 only |
| CASE003-06 | Full alert timeline, Run 1 through Run 2, including rule 40112 and trailing failures |
| CASE003-07 | Wazuh Discover: rule 5760/5503 hits (46 total) across both runs |
| CASE003-08 | Wazuh Discover: rule 5715 successes (admin + labtest) |
| CASE003-09 | Wazuh Discover: correlation rules 5763 and 5551 (level 10) |
| CASE003-10 | Wazuh alert detail: rule 40112 (level 12, full MITRE mapping) |

`active-responses.log` emptiness was confirmed via CLI output directly (Section 4.3); no separate screenshot was captured for this negative result.

## 11. Cleanup

At the conclusion of the investigation, the test account and its scoped exception were removed from the server:

```bash
sudo rm /etc/ssh/sshd_config.d/01-labtest-exception.conf
sudo sshd -t && sudo systemctl restart ssh
sudo deluser --remove-home labtest
```

Both removals were verified: `labtest` no longer authenticates with a password, and the account no longer exists on the system. The server was restored to its original hardened configuration.

---

**END OF REPORT**

**Project:** SOC Analyst Home Lab
**Investigation:** Case 003 — Part 2 of 2
**Platform:** Wazuh 4.14
