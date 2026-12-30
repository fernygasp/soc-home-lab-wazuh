# SECURITY INVESTIGATION REPORT

**Case ID:** SOC-CASE-003 (Part 1 of 2)
**Title:** RDP Brute Force Attack Attempt — No Session Obtained with NLA Enabled
**Analyst:** Junior SOC Analyst
**Date:** December 22, 2026
**Status:** Closed
**Final Classification:** No RDP Session Obtained — Valid Password Identified, NLA Likely Cause of Later Tool Failures
**SIEM:** Wazuh 4.14

---

## 1. Executive Summary

This investigation simulated a brute force attack against the RDP service (TCP port 3389) of the Lab v2 Windows 11 endpoint, using a Kali Linux attacker VM on an isolated internal network.

Two widely used brute force tools, Hydra and Ncrack, were used against the target. In its first run, Hydra identified the valid password but reported that the account was not active for remote desktop. After the account was added to the *Remote Desktop Users* group, neither Hydra nor Ncrack could complete the RDP connection. A legitimate RDP client (FreeRDP / `xfreerdp`) was used to confirm that the service itself was reachable and correctly configured.

**Network Level Authentication (NLA)** was enabled on the target and is the likely cause of these later failures. This was not isolated by a control test with NLA disabled, and the result of the first Hydra run shows that NLA did not prevent password guessing in every case.

Neither brute force tool obtained an RDP session. However, the valid password was identified, so the test account's credential must be considered exposed.

## 2. Objective

- Simulate a brute force attack against RDP from an isolated attacker machine.
- Observe how Wazuh and Sysmon record the attack attempt.
- Evaluate the effectiveness of a default Windows security control (NLA) against common brute force tooling.

## 3. Lab Setup

| Component | Configuration |
|---|---|
| Target | Windows 11 VM (Lab v2 endpoint), user `labuser` added to the *Remote Desktop Users* group |
| Target network | Internal Network (isolated segment shared only with the attacker VM) |
| Attacker | Kali Linux VM, same Internal Network segment |
| Attacker IP | 10.42.0.1 |
| Target IP (internal segment) | 10.42.0.160 |
| Wordlist | 5 passwords, including the correct one (`Password123`) |
| Snapshot before testing | `02-pre-bruteforce` |

## 4. Attack Attempts and Results

### 4.1 Hydra — RDP module

```
hydra -l labuser -P passwords.txt rdp://10.42.0.160
```

**First run:** Hydra correctly guessed the valid password but reported the account as *"might be valid but account not active for remote desktop"*. Root cause: `labuser` was not yet a member of the *Remote Desktop Users* local group.

**Fix applied:** `labuser` was added to *Remote Desktop Users* (performed from the VM console, since the same operation over an SSH session failed with *Access Denied* — consistent with the User Account Control remote restriction for non-built-in local administrators).

**Second run:**

```
hydra -t 4 -V -f -l labuser -P passwords.txt rdp://10.42.0.160
```

Result:

```
[ERROR] freerdp: The connection failed to establish.
1 of 1 target completed, 0 valid password found
```

Hydra's own documentation marks its RDP module as experimental.

### 4.2 Ncrack — RDP module

```
ncrack -u labuser -P passwords.txt -p 3389 10.42.0.160 -v -d3
```

Result:

```
nsock READ timeout!
Attempts: total 0 completed 0 supported 0
```

Ncrack was unable to complete the handshake and never reached the point of submitting any credential.

### 4.3 Network and Service Validation

To rule out a network, firewall, or misconfiguration issue, the following checks were performed before concluding the investigation:

- `nmap -p 3389 10.42.0.160` — port reported as **open**.
- `ping` from the attacker VM — reachable.
- `xfreerdp /v:10.42.0.160 /u:labuser /p:Password123` — **connection succeeded**.

This confirmed that the RDP service was reachable, correctly configured, and that the credential (`labuser` / `Password123`) was valid. The failure was therefore more likely related to how the brute force tools handle RDP than to the network or the service itself.

## 5. Likely Cause

```powershell
(Get-WmiObject -Class Win32_TSGeneralSetting -Namespace root\cimv2\terminalservices -Filter "TerminalName='RDP-tcp'").UserAuthenticationRequired
```

This confirmed that **Network Level Authentication (NLA)** was enabled on the target. NLA requires the client to authenticate before a full RDP session is established. `xfreerdp` completed this negotiation; Hydra (second run) and Ncrack did not.

**Limitation:** NLA is the likely cause, not a confirmed one. The first Hydra run identified the valid password, which indicates that at least one credential was evaluated by the target. Hydra's RDP module is also marked as experimental, so a tool problem cannot be excluded.

**Test needed to confirm it:** repeat the same Hydra and Ncrack commands with NLA disabled on the isolated VM, with all other settings unchanged, then re-enable NLA. If the tools work only with NLA disabled, the cause is confirmed.

## 6. MITRE ATT&CK Mapping

| Technique | Description |
|---|---|
| T1110 | Brute Force |
| T1021.001 | Remote Services: Remote Desktop Protocol |

Technique T1110 was partially successful: the first Hydra run identified the valid password, but no RDP session (T1021.001) was obtained by the brute force tools.

## 7. Findings

1. The RDP service was reachable and correctly configured on the isolated network segment.
2. The test credential (`labuser` / `Password123`) was valid and could authenticate using a standards-compliant RDP client.
3. The first Hydra run identified the valid password, while the account was not yet allowed to use Remote Desktop. The second Hydra run and Ncrack failed to complete the connection.
4. No Sysmon or Wazuh telemetry related to the brute force tools was documented in this case. Because the first run appears to have reached credential evaluation, the Windows Security log (Event IDs 4624 and 4625) should be checked before concluding that no logon events were generated.
5. NLA is the likely reason for the later tool failures, but its effect was not isolated by a control test.

## 8. Analyst Conclusion

The simulated brute force attack did not produce an RDP session, although the target was reachable and the service worked with a legitimate client. NLA is the most likely explanation for the failures after the first run. The attack cannot be described as fully blocked, because the first Hydra run had already identified the valid password.

**Final Classification: NO RDP SESSION OBTAINED — VALID PASSWORD IDENTIFIED, NLA LIKELY CAUSE OF LATER TOOL FAILURES**

**Recommended Disposition:** Keep NLA enabled on all RDP-exposed endpoints, but do not rely on it alone: use strong passwords and an account lockout policy. Repeat the test with NLA disabled to confirm the cause. Proceed with an SSH-based brute force simulation (Part 2) to continue the detection and alerting investigation for the T1110 technique.

## 9. Lessons Learned

- Not every unsuccessful test is a failed investigation: understanding *why* an attack did not work is itself a finding.
- Brute force tooling varies in protocol support; a single failed tool does not confirm a target is invulnerable, and a single successful client does not confirm a target is vulnerable.
- Contradictory results must be explained, not ignored: one early success from a tool can change the conclusion of the whole case.
- Validating a target with a legitimate client is a necessary step before concluding that an attack tool's failure reflects a security control, rather than a lab misconfiguration.
- Remote PowerShell sessions can run with a filtered access token for local (non-built-in) administrator accounts; some administrative operations must be performed from the local console or require `LocalAccountTokenFilterPolicy` to be configured.

**END OF REPORT**

**Project:** SOC Analyst Home Lab
**Investigation:** Case 003 — Part 1 of 2
**Platform:** Wazuh 4.14
