# CASE004 – Simulated Persistence via Atomic Red Team (T1547.001 & T1053.005)

**Date:** 2026-12-24
**Analyst:** Fernando Gasparini
**Environment:** SOC Home Lab v2 (Wazuh 4.14, Sysmon with sysmon-modular config)
**Status:** Closed

---

## 1. Executive Summary

This investigation simulates two common **persistence** techniques using the [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam) framework against the lab's Windows 11 endpoint: **T1547.001 (Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder)** and **T1053.005 (Scheduled Task/Job: Scheduled Task)**. The goal was to verify whether the MITRE ATT&CK tags embedded in the Sysmon configuration (`sysmonconfig.xml`) reliably translate into accurate, actionable Wazuh alerts — following up directly on the detection-gap question raised in CASE002.

The results were mixed and more nuanced than a simple "detected / not detected" outcome:

- **T1547.001** was detected precisely: a single, correctly MITRE-mapped alert (rule 92302, level 6) with an accurate, human-readable description and only one firing.
- **T1053.005** was also technically detected with a correct MITRE mapping (rule 92154, level 4) — but that same rule fires continuously from legitimate Windows activity (**74 times in roughly 2 hours of normal uptime**), making it practically useless as a standalone indicator. A second alert on the same action (rule 92032) fired with the **wrong** MITRE mapping entirely.
- An unrelated but significant finding emerged during the **setup phase**: a legitimate PowerShell module test file was flagged by Wazuh as a **critical (level 15)** alert mapped to T1105 (Ingress Tool Transfer / C2) — a severe false positive worth flagging on its own.

## 2. Objective

1. Execute a minimal, safe atomic test for T1547.001 and for T1053.005 on the lab endpoint.
2. Determine whether Wazuh generates a dedicated, correctly MITRE-mapped alert for each technique, or whether the Sysmon-level tagging exists without a corresponding Wazuh-level detection (the gap identified in CASE002).
3. Where a detection exists, assess its practical usability for an analyst (precision, severity, noise volume).

## 3. Environment / Scope

| Component | Detail |
|---|---|
| Wazuh Manager | `soc-wazuh`, 192.168.1.150, Wazuh 4.14 (manager + indexer + dashboard) |
| Endpoint | `WIN11-LAB-01`, agent id `003`, IP 192.168.1.85, Windows 11 |
| EDR telemetry | Sysmon (sysmon-modular config, schema 4.91) + Wazuh agent |
| Attack tooling | Invoke-AtomicRedTeam v2.1.0 (`Invoke-AtomicTest`), installed locally on the endpoint |
| Techniques tested | T1547.001 (Registry Run Keys / Startup Folder), T1053.005 (Scheduled Task) |

## 4. Setup

1. Installed the framework:
   ```powershell
   Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
   Install-AtomicRedTeam -getAtomics -Force
   Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
   ```
   The execution policy had to be relaxed (scoped to the current PowerShell session only) because the `powershell-yaml` dependency module could not otherwise load.

2. **Finding — Windows Defender flagged the framework itself.** Shortly after the initial `-getAtomics` download, Windows Security logged six "Threat found - action needed" (Severe) detections against files inside the newly extracted `C:\AtomicRedTeam\atomics\` tree — expected behavior, since the atomics folder legitimately contains proof-of-concept hacktool binaries and scripts used for adversary emulation.

   ![Windows Defender Threat Detected](screenshots/CASE004-02-Defender-Threat-Detected.png)

3. A scoped exclusion was added to allow the framework to run for the duration of the test, and the installation was repeated to restore any quarantined files:
   ```powershell
   Add-MpPreference -ExclusionPath "C:\AtomicRedTeam"
   Install-AtomicRedTeam -getAtomics -Force
   Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
   Get-Command Invoke-AtomicTest   # confirmed v2.1.0 loaded
   ```

   ![Atomic Red Team Setup](screenshots/CASE004-03-Install-AtomicRedTeam-Setup.png)

4. **Finding — a critical false positive during setup.** While reviewing Wazuh during this phase, a **level 15 (critical)** alert appeared: **rule 92213**, *"Executable file dropped in folder commonly used by malware"*, mapped to **T1105 (Ingress Tool Transfer, Command and Control)**, with `rule.mail: true` (configured to trigger an email notification). Inspecting the raw event showed the actual file was:
   ```
   C:\Users\testuser\AppData\Local\Temp\1804652799\powershell-yaml\Tests\powershell-yaml.Tests.ps1
   ```
   — a Pester unit-test script bundled with the `powershell-yaml` PowerShell module, a legitimate dependency pulled in automatically while installing Invoke-AtomicRedTeam. This is not malware, not an executable, and not related to any attacker activity — it is simply a `.ps1` file that happened to land in a `%TEMP%` subfolder that the rule's heuristic treats as "commonly used by malware."

   ![Wazuh Alert Rule 92213 Critical False Positive](screenshots/CASE004-01-Wazuh-Alert-Rule92213-CriticalFP.png)

5. Reviewed the available atomic tests for each technique with `-ShowDetails` and selected the simplest, safest option for each — no elevation required, no external downloads, built-in cleanup:

   | Technique | Test chosen | Command |
   |---|---|---|
   | T1547.001 | #1 – "Reg Key Run" | `REG ADD "HKCU\...\Run" /V "Atomic Red Team" /t REG_SZ /F /D "C:\Path\AtomicRedTeam.exe"` |
   | T1053.005 | #2 – "Scheduled task Local" | `SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10` |

   ![T1547.001 ShowDetails](screenshots/CASE004-04-T1547.001-ShowDetails.png)
   ![T1053.005 ShowDetails](screenshots/CASE004-05-T1053.005-ShowDetails.png)

## 5. Timeline / Evidence

| # | Local Time (UTC+1) | Event |
|---|---|---|
| 1 | 16:32:13 | `powershell-yaml` test script created in `%TEMP%` → **rule 92213 (level 15, critical FP)** fires, mapped to T1105 |
| 2 | 16:35–16:36 | Windows Defender flags 6 files inside `C:\AtomicRedTeam\atomics\` as "Severe" threats |
| 3 | 16:39 | Scoped Defender exclusion added; framework reinstalled and imported successfully |
| 4 | ~16:47 | `Invoke-AtomicTest T1547.001 -ShowDetails` reviewed, test #1 selected |
| 5 | ~16:48 | `Invoke-AtomicTest T1053.005 -ShowDetails` reviewed, test #2 selected |
| 6 | 17:13:10 | **Test 1 executed**: `REG ADD` writes `HKCU\...\Run\Atomic Red Team` → **rule 92302 (level 6)** fires, correctly mapped to **T1547.001** |
| 7 | 17:31:51 | **Test 2 executed**: `schtasks.exe` creates scheduled task `spawn` → **rule 92032 (level 3)** fires, mapped to the **wrong** techniques (T1087, T1059.003) |
| 8 | 17:31:51 (+76 ms) | `schtasks.exe` loads `taskschd.dll` (Task Scheduler COM API) → **rule 92154 (level 4)** fires, correctly mapped to **T1053.005** |
| 9 | 17:57–18:02 | Manual count confirms rule 92154 fired **74 times in ~2 hours** of normal endpoint uptime |

## 6. Analysis

### 6.1 T1547.001 – Registry Run Key (clean detection)

![T1547.001 Test 1 Execution](screenshots/CASE004-06-T1547.001-Test1-Execution.png)

The attack command (`reg.exe` writing to `HKCU\...\CurrentVersion\Run`) generated Sysmon Event ID 13 (RegistryEvent – SetValue), already tagged by the Sysmon config itself (`ruleName: technique_id=T1547.001,technique_name=Registry Run Keys / Startup Folder`). Unlike the CASE002 finding — where a Sysmon-level MITRE tag turned out to be purely cosmetic — here Wazuh's own ruleset (group `sysmon_eid13_detections`) **independently reproduces the same mapping** through rule **92302** (level 6):

> *"Registry entry to be executed on next logon was modified using command line application reg.exe"*

The alert fired exactly once (`firedtimes: 1`), is specific, correctly attributes the MITRE technique (Persistence, Privilege Escalation), and would be immediately actionable for an analyst. This is a precise, low-noise detection.

![Wazuh Alert Rule 92302 T1547.001](screenshots/CASE004-07-Wazuh-Alert-Rule92302-T1547001.png)

### 6.2 T1053.005 – Scheduled Task (correct mapping, but unusable due to noise)

![T1053.005 Test 2 Execution](screenshots/CASE004-08-T1053.005-Test2-Execution.png)

The same underlying action — `schtasks.exe` creating task `spawn` — produced **two separate alerts within 76 ms of each other**, built from two different Sysmon event types:

- **Rule 92032** (level 3), from Sysmon Event ID 1 (Process Create) for `schtasks.exe`: description *"Suspicious Windows cmd shell execution"*, mapped to **T1087 (Account Discovery)** and **T1059.003 (Windows Command Shell)**. This mapping is generic and incorrect — it ignores the `T1053.005` tag that Sysmon itself had already attached to the same event (`ruleName: technique_id=T1053.005,technique_name=Scheduled Task`), and instead matches a broad pattern for any suspicious `cmd.exe` child process.
- **Rule 92154** (level 4), from Sysmon Event ID 7 (Image Load) for `schtasks.exe` loading `taskschd.dll`: description *"Process loaded taskschd.dll module. May be used to create delayed malware execution"*, **correctly** mapped to **T1053.005** (Execution, Persistence, Privilege Escalation).

![Wazuh Alert Rule 92154 T1053.005](screenshots/CASE004-09-Wazuh-Alert-Rule92154-T1053005.png)

So a correctly-mapped alert for T1053.005 does exist — but it is built on a very weak signal: any process that loads `taskschd.dll` triggers it, including routine, entirely legitimate Task Scheduler COM API activity (Windows Update maintenance tasks, system housekeeping, etc.). A manual count confirmed rule 92154 fired **74 times in roughly 2 hours** of normal, idle lab uptime with no attacker activity involved. In a real environment this volume would bury any genuine persistence attempt in noise, and an analyst relying on `rule.level` or `rule.mitre.id` alone would have no way to separate the one malicious firing from the surrounding 73 benign ones without additional correlation (e.g., parent process, command line content, or pairing with the — mis-mapped — rule 92032 event).

![Rule 92154 Noise Count](screenshots/CASE004-10-Wazuh-Rule92154-NoiseCount.png)

### 6.3 Setup-phase false positive (T1105, critical)

Worth flagging separately because of its severity: rule 92213 fires at **level 15, one step below the maximum of Wazuh's 0–16 scale**, is configured to trigger email notification (`rule.mail: true`), and is mapped to a Command-and-Control technique (T1105) — yet it was triggered by a benign unit-test script shipped with a standard PowerShell module. The rule's heuristic (file type + "suspicious" temp path) has no awareness of process lineage or digital signature, so it cannot distinguish a dropped payload from routine package-manager/test-framework activity. In a production SOC this would be the kind of alert that trains analysts to distrust "critical" severity labels over time.

## 7. MITRE ATT&CK Mapping

| Technique | Tactic | Wazuh Rule | Level | Mapping Accuracy | Alert Volume |
|---|---|---|---|---|---|
| T1547.001 – Registry Run Keys / Startup Folder | Persistence, Privilege Escalation | 92302 | 6 | Correct | 1 (precise) |
| T1053.005 – Scheduled Task | Execution, Persistence, Privilege Escalation | 92154 | 4 | Correct | 74 / 2h (very noisy) |
| T1053.005 – Scheduled Task (same action, different rule) | — | 92032 | 3 | **Incorrect** (mapped to T1087 / T1059.003) | — |
| T1105 – Ingress Tool Transfer (false positive) | Command and Control | 92213 | 15 | **False positive** | 7 (over the setup window) |

## 8. Findings

1. Unlike CASE002, where a Sysmon MITRE tag had no corresponding Wazuh rule at all, this case shows Wazuh's Sysmon ruleset **does** implement dedicated, independently-mapped rules for both T1547.001 and T1053.005 — the "tag-only, no alert" gap does not apply here.
2. Detection quality differs sharply between the two techniques: T1547.001 is precise and low-noise; T1053.005 is technically correct but operationally unusable without further tuning or correlation.
3. The same underlying action can trigger multiple Wazuh rules built from different Sysmon event types, with **inconsistent MITRE accuracy** between them (92032 vs 92154) — relying on a single alert's `rule.mitre.id` is not sufficient to confirm or rule out a technique.
4. A legitimate software dependency (Pester test script) triggered a **critical-severity (level 15), email-notifying** rule (92213) — a false positive with outsized alert-fatigue potential precisely because of its severity label.
5. No active response is configured for any of these rules (consistent with the finding already documented in CASE003 Part 2) — detection exists, but no automated containment follows it.

## 9. Analyst Conclusion

Wazuh's Sysmon-based ruleset provides genuine, independently-verified detection coverage for both tested persistence techniques — a materially different outcome from CASE002. However, coverage alone is not the same as usability: T1053.005 detection is undermined by a high-volume, low-precision rule (92154) and a second, mis-mapped rule (92032) on the very same event. The critical-severity false positive on a benign PowerShell test script (92213) further shows that `rule.level` cannot be trusted in isolation to triage incoming alerts.

## 10. Recommended Disposition

- **T1547.001 (rule 92302):** retain as-is; precise and actionable.
- **T1053.005 (rule 92154):** tune or suppress for routine `svchost.exe`/`schtasks.exe` → `taskschd.dll` loads from trusted parents; consider correlating with rule 92032 (same timestamp, same ProcessGuid) to build a single higher-confidence composite alert.
- **T1053.005 (rule 92032):** correct the MITRE mapping, or add a specific rule matching `schtasks.exe /Create` command-line patterns directly, rather than relying on a generic "suspicious cmd shell" rule.
- **T1105 (rule 92213):** add a path/process-lineage exception for known package-manager and test-framework temp directories, or at minimum remove `rule.mail` from this rule given its false-positive rate.

## 11. Lessons Learned

- A Sysmon-level MITRE tag (`ruleName`) is not reliable evidence of what Wazuh will actually report: in this case the tag was correct, but two different Wazuh rules interpreted the same tagged event differently — one right, one wrong.
- Severity level alone is a poor triage signal: the single highest-severity alert in this entire exercise (level 15) was the least meaningful, triggered by legitimate tooling.
- Alert *volume* over a time window is as important as MITRE mapping accuracy when judging whether a detection rule is usable in practice — a "correct" alert that fires 74 times in 2 hours from benign activity provides little practical value without additional correlation logic.
- Cross-checking timestamps between the attacker action and the Wazuh alert (as done here for rule 92032 vs 92154) is essential before attributing an alert to a specific test — two unrelated events can otherwise be easily confused.

## 12. Cleanup

- [x] `Invoke-AtomicTest T1547.001 -TestNumbers 1 -Cleanup` (remove registry Run key)
- [x] `Invoke-AtomicTest T1053.005 -TestNumbers 2 -Cleanup` (remove scheduled task `spawn`)
- [x] `Remove-MpPreference -ExclusionPath "C:\AtomicRedTeam"` (remove Defender exclusion) — confirmed via `Get-MpPreference | Select-Object -ExpandProperty ExclusionPath` returning empty
- [x] Verify via `Get-ItemProperty` / `Get-ScheduledTask` that both artifacts are gone — confirmed: registry value and scheduled task both absent
- [x] Final clean state documented; VM can be reverted to the pre-CASE004 baseline snapshot if needed (no new snapshot required)

## 13. Evidence Index

| ID | File | Description |
|---|---|---|
| CASE004-01 | `screenshots/CASE004-01-Wazuh-Alert-Rule92213-CriticalFP.png` | Critical (level 15) false positive on `powershell-yaml` test script, mapped to T1105 |
| CASE004-02 | `screenshots/CASE004-02-Defender-Threat-Detected.png` | Windows Defender "Threat found" detections against Atomic Red Team files |
| CASE004-03 | `screenshots/CASE004-03-Install-AtomicRedTeam-Setup.png` | Framework installation, Defender exclusion, successful import |
| CASE004-04 | `screenshots/CASE004-04-T1547.001-ShowDetails.png` | Atomic test catalog for T1547.001 (`-ShowDetails`) |
| CASE004-05 | `screenshots/CASE004-05-T1053.005-ShowDetails.png` | Atomic test catalog for T1053.005 (`-ShowDetails`) |
| CASE004-06 | `screenshots/CASE004-06-T1547.001-Test1-Execution.png` | Execution of Test 1 (Reg Key Run) |
| CASE004-07 | `screenshots/CASE004-07-Wazuh-Alert-Rule92302-T1547001.png` | Wazuh alert — rule 92302, correct T1547.001 mapping |
| CASE004-08 | `screenshots/CASE004-08-T1053.005-Test2-Execution.png` | Execution of Test 2 (Scheduled task Local) |
| CASE004-09 | `screenshots/CASE004-09-Wazuh-Alert-Rule92154-T1053005.png` | Wazuh alert — rule 92154, correct T1053.005 mapping |
| CASE004-10 | `screenshots/CASE004-10-Wazuh-Rule92154-NoiseCount.png` | Query confirming 74 firings of rule 92154 in ~2 hours |

*(Rule 92032 is documented from its raw JSON log in Section 6.2; no dedicated screenshot was captured for this specific alert.)*
