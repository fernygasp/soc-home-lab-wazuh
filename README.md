# SOC Analyst Home Lab — Wazuh

A hands-on home lab built to practice SOC analyst skills: log collection, alert triage, threat detection tuning, and incident reporting, using an open-source SIEM stack.

## Overview

This lab simulates a small Security Operations Center environment. A Wazuh manager collects telemetry from a monitored Windows endpoint (Sysmon + Windows Event Logs) and from itself (Linux authentication logs), while a Kali Linux VM is used to generate realistic attacker activity for detection testing.

Each investigation below follows a consistent structure: objective, evidence, analysis, MITRE ATT&CK mapping, and a final classification — the same format used for real SOC incident reports.

## Architecture

```
[ Admin PC ] --SSH--> [ soc-wazuh ]  <--- agent traffic ---  [ Windows 11 VM ]
                      Ubuntu Server                          Sysmon + Wazuh agent
                      Wazuh 4.14 (all-in-one)
                           ^
                           | SSH brute force testing
                           |
                     [ Kali Linux VM ]
```

| Component | Details |
|---|---|
| SIEM | Wazuh 4.14 (manager, indexer, dashboard — all-in-one) |
| SIEM host | Ubuntu Server 24.04 LTS |
| Monitored endpoint | Windows 11, Sysmon ([sysmon-modular](https://github.com/olafhartong/sysmon-modular) configuration) + Wazuh agent |
| Attacker machine | Kali Linux |
| Hypervisor | Oracle VirtualBox |

Full setup details: [`infrastructure/lab-v2-infrastructure.md`](infrastructure/lab-v2-infrastructure.md) (current setup) and [`infrastructure/lab-v1-infrastructure.md`](infrastructure/lab-v1-infrastructure.md) (initial version, kept for history).

## Investigations

| Case | Title | MITRE ATT&CK | Outcome |
|---|---|---|---|
| [CASE001](investigations/case-001-powershell-execution/report.md) | Suspicious PowerShell Execution | T1059.001 | Authorized lab activity — closed as benign |
| [CASE002](investigations/case-002-network-connections/report.md) | Unusual Network Connections (mDNS) | T1571 | False positive — Sysmon config tag explained, no threat |
| [CASE003 — Part 1](investigations/case-003-bruteforce-detection/part1-rdp-attempt.md) | RDP Brute Force Attempt | T1110, T1021.001 | No RDP session obtained — valid password identified in the first run; NLA is the likely cause of the later tool failures |
| [CASE003 — Part 2](investigations/case-003-bruteforce-detection/part2-ssh-detection.md) | SSH Brute Force — Detection Threshold Analysis | T1110, T1078 | Attack successful — detected via a 3-tier correlation escalation, no automatic response configured |
| [CASE004](investigations/case-004-atomic-persistence/report.md) | Simulated Persistence (Atomic Red Team) | T1547.001, T1053.005 | Mixed — precise detection for Registry Run Key, noisy/mis-mapped for Scheduled Task |

## Key Findings Across the Lab

- Detection rules in Wazuh are frequency-based: a handful of failed logins produces only low-severity noise, while sustained attempts escalate through intermediate correlation rules before reaching a high-severity, actionable alert (CASE003 — Part 2).
- A failed attack needs a tested explanation: Hydra and Ncrack could not complete RDP authentication with NLA enabled, but an earlier Hydra run had already identified the valid password, so NLA is documented as the likely cause, not a proven one (CASE003 — Part 1).
- MITRE ATT&CK tags present in Sysmon telemetry originate from the Sysmon configuration itself, not from Wazuh's detection engine — an important distinction when writing incident reports (CASE002).
- The same simulated action can trigger multiple Wazuh rules with inconsistent MITRE accuracy, and a rule's severity level alone is not a reliable triage signal — a benign PowerShell test file triggered the highest-severity alert in the entire lab (CASE004).

## Tech Stack

`Wazuh 4.14` · `Sysmon` · `Ubuntu Server 24.04` · `Windows 11` · `Kali Linux` · `VirtualBox` · `Hydra` · `Ncrack` · `Atomic Red Team`

## Certification

This lab was built as part of my preparation for the **TryHackMe Security Analyst Level 1 (SAL1)** certification, following completion of the SOC Level 1 learning path.

## About

Transitioning into a Junior SOC Analyst role. Connect with me on [LinkedIn](https://www.linkedin.com/in/fernando-gasparini-144671406).
