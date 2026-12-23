# SECURITY INVESTIGATION REPORT

**Case ID:** SOC-CASE-003 (Part 1 of 2)
**Title:** RDP Brute Force Attack Attempt — Blocked by Network Level Authentication
**Analyst:** Junior SOC Analyst
**Date:** December 22, 2026
**Status:** Closed
**Final Classification:** Attack Attempt Unsuccessful — Target Protected by NLA
**SIEM:** Wazuh 4.14

---

## 1. Executive Summary

This investigation simulated a brute force attack against the RDP service (TCP port 3389) of the Lab v2 Windows 11 endpoint, using a Kali Linux attacker VM on an isolated internal network.

Two widely used brute force tools, Hydra and Ncrack, were used against the target. Both failed to complete the RDP authentication handshake. A legitimate RDP client (FreeRDP / `xfreerdp`) was used to confirm that the service itself was reachable and correctly configured.

The investigation concluded that **Network Level Authentication (NLA)**, enabled by default on the target, requires a pre-authentication step that neither Hydra's nor Ncrack's RDP modules currently support. As a result, the simulated attack could not reach the point of submitting credentials.

No successful or partial authentication occurred during this test. The endpoint's RDP exposure, as configured, resisted automated brute force attempts from both tools used.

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

This confirmed that the RDP service was reachable, correctly configured, and that the credential (`labuser` / `Password123`) was valid. The failure was isolated to the brute force tools' RDP implementations, not to the network or the target configuration.

## 5. Root Cause

```powershell
(Get-WmiObject -Class Win32_TSGeneralSetting -Namespace root\cimv2\terminalservices -Filter "TerminalName='RDP-tcp'").UserAuthenticationRequired
```

This confirmed that **Network Level Authentication (NLA)** was enabled on the target. NLA requires the client to authenticate before a full RDP session is established. `xfreerdp` implements this negotiation; Hydra's and Ncrack's RDP modules, at the versions used, do not.

## 6. MITRE ATT&CK Mapping

| Technique | Description |
|---|---|
| T1110 | Brute Force |
| T1021.001 | Remote Services: Remote Desktop Protocol |

Technique T1110 was attempted but did not succeed in reaching the credential-submission stage, due to the NLA control described above.

## 7. Findings

1. The RDP service was reachable and correctly configured on the isolated network segment.
2. The test credential (`labuser` / `Password123`) was valid and could authenticate using a standards-compliant RDP client.
3. Both Hydra and Ncrack failed to complete the RDP authentication handshake against a target with NLA enabled.
4. No failed or successful logon attempt from the brute force tools reached the point of being evaluated by Windows authentication, and therefore no related Sysmon or Wazuh telemetry was generated by Hydra or Ncrack.
5. NLA functioned as an effective control against this class of automated brute force tooling.

## 8. Analyst Conclusion

The simulated brute force attack against RDP did not succeed, not because the target was unreachable or misconfigured, but because a standard Windows security control (NLA) prevented the attacking tools from completing authentication. This is treated as a successful demonstration of a working control rather than a failed test.

**Final Classification: ATTACK ATTEMPT UNSUCCESSFUL — TARGET PROTECTED BY NLA**

**Recommended Disposition:** Keep NLA enabled on all RDP-exposed endpoints. Proceed with an SSH-based brute force simulation (Part 2) to continue the detection and alerting investigation for the T1110 technique.

## 9. Lessons Learned

- Not every unsuccessful test is a failed investigation: understanding *why* an attack did not work is itself a finding.
- Brute force tooling varies in protocol support; a single failed tool does not confirm a target is invulnerable, and a single successful client does not confirm a target is vulnerable.
- Validating a target with a legitimate client is a necessary step before concluding that an attack tool's failure reflects a security control, rather than a lab misconfiguration.
- Remote PowerShell sessions can run with a filtered access token for local (non-built-in) administrator accounts; some administrative operations must be performed from the local console or require `LocalAccountTokenFilterPolicy` to be configured.

**END OF REPORT**

**Project:** SOC Analyst Home Lab
**Investigation:** Case 003 — Part 1 of 2
**Platform:** Wazuh 4.14
