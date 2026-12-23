# SOC Home Lab v2 – Infrastructure Setup

**Version:** Lab v2  
**Replaces:** Lab v1 (monitored endpoint = physical Windows 11 workstation)  
**Status:** Operational  
**Last updated:** December 2026

\---

## 1\. Overview

Lab v2 is the second iteration of my personal Security Operations Center (SOC) home lab.

In Lab v1 the monitored endpoint was my own Windows 11 workstation. In Lab v2 the endpoint is a **dedicated Windows 11 virtual machine**. The Wazuh SIEM server and the Sysmon configuration were kept unchanged, so the results of the previous investigations (CASE 001 and CASE 002) remain comparable with the new ones.

## 2\. Why a New Endpoint

|Limitation in Lab v1|Improvement in Lab v2|
|-|-|
|The endpoint was a personal workstation: telemetry was mixed with daily activity (browser, games, local network discovery).|A clean, dedicated endpoint: only lab activity is recorded.|
|Running attack simulations (brute force, Atomic Red Team) on the main PC is unsafe.|Simulations run in a VM and can be rolled back with snapshots.|
|No rollback to a known-good state.|Snapshot-based workflow: revert after every test.|
|Screenshots could expose personal information.|Screenshots contain only lab data.|

## 3\. Architecture

```
\[ Admin PC ] --SSH--> \[ soc-wazuh ]  <--- agent traffic ---  \[ Windows 11 VM ]
                      Ubuntu Server                          Sysmon + Wazuh agent
                      Wazuh 4.14 (all-in-one)
```

|Component|Configuration|
|-|-|
|Host|AMD Ryzen 7 2700X, 16 GB RAM, 1 TB SSD|
|Hypervisor|Oracle VirtualBox 7.2|
|SIEM server VM|Ubuntu Server 24.04 LTS, hostname `soc-wazuh`|
|SIEM platform|Wazuh 4.14 all-in-one (manager, indexer, dashboard)|
|SIEM VM resources|\[vCPU:4 / RAM: 6GB / disk: 80 GB]|
|Endpoint VM|Windows 11 Enterprise Evaluation, English (US) \[10.0.26300.9457]|
|Endpoint VM resources|\[vCPU: 2 / RAM: 4 GB / disk: 60 GB]|
|Endpoint telemetry|Microsoft Sysmon with `sysmonconfig.xml`|
|Endpoint agent|Wazuh agent 4.14.x (same major version as the manager)|
|Endpoint agent name|\[WIN11-LAB-01]|
|Network (SIEM VM)|Bridged Adapter, static LAN address `192.168.1.150` |
|Network (endpoint VM)|Bridged Adapter |
|Administration|SSH from the admin PC to the SIEM VM|

## 4\. Sysmon Configuration

The endpoint uses `sysmonconfig.xml`, a modified and merged version of **Sysmon-Modular** by Olaf Hartong (schema version 4.91):
[https://github.com/olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular)

The configuration records, among others: process creation, network connections, registry events, named pipes, image loads, DNS queries and executable file detections.

Notes:

* The MITRE ATT\&CK tags shown in the `RuleName` field of Sysmon events come from this configuration, **not** from Wazuh. For example, destination port 5353 (mDNS) is tagged `T1571 – Non-Standard Port` (see CASE 002).
* Clipboard capture and deleted-file archiving are not enabled.

Installation on the endpoint (PowerShell as Administrator):

```powershell
.\\Sysmon64.exe -accepteula -i sysmonconfig.xml
Get-Service Sysmon64
```

## 5\. Wazuh Configuration

**Sysmon log collection (agent).** In `C:\\Program Files (x86)\\ossec-agent\\ossec.conf`:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log\_format>eventchannel</log\_format>
</localfile>
```

Then restart the agent service: `Restart-Service -Name wazuh`.

**Event archiving (manager).** Archive logging is enabled on the manager, so all collected events are stored in `/var/ossec/logs/archives/archives.json`, including events that do not generate alerts. This was used to analyse network telemetry in CASE 002.

## 6\. Migration from Lab v1

1. Created the Windows 11 VM and installed VirtualBox Guest Additions (shared clipboard enabled).
2. Took a snapshot of the clean installation before installing any tool.
3. Installed Sysmon with the **same configuration** used in Lab v1.
4. Deployed the Wazuh agent from the dashboard and enrolled it with a new, unique agent name.
5. Configured Sysmon event collection and verified that the agent status is **Active**.
6. Stopped and uninstalled the Wazuh agent on the old workstation, then removed its registrations from the manager (`manage\_agents -r <ID>`).
7. Took the baseline snapshot of the configured endpoint.

## 7\. Validation

The PowerShell test from **CASE 001** was reproduced on the new endpoint. The test confirms the full telemetry pipeline: Sysmon → Wazuh agent → manager → alert in the dashboard.

## 8\. Lessons Learned

* **Agent re-enrollment:** the old agent kept re-registering with a new ID as long as its service was running. Stopping and uninstalling the agent *before* removing its registrations from the manager fixed the issue.
* **Reproducibility:** reusing the same Sysmon configuration and the same test command made it possible to validate the new lab against a known result.
* **Isolation:** a dedicated endpoint removes personal activity from the logs and makes alerts easier to interpret.

## 9\. Snapshot Policy and Next Steps

Snapshots of the endpoint VM:

|Snapshot|Purpose|
|-|-|
|`00-clean-install`|Fresh Windows installation, before any tool|
|`01-baseline`|Sysmon and Wazuh agent installed and working |

Planned next steps:

* Isolate the endpoint network (host-only or internal network) before attack simulations.
* Add a Kali Linux VM to generate attacks (brute force with Hydra).
* Run Atomic Red Team tests mapped to MITRE ATT\&CK and document detection gaps.
* Write custom Wazuh rules and decoders to close those gaps.

