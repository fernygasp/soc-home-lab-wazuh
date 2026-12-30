# CASE 002 – Suspicious Network Connections

**Case ID:** CASE-002  
**Investigation Date:** December 15, 2026  
**Platform:** Wazuh 4.14  
**Endpoint:** WINDOWS-11-ENDPOINT  
**Log Source:** Microsoft Sysmon – Event ID 3  
**Status:** Completed  
**Classification:** Benign Network Activity – No Security Alert Generated

## 1. Executive Summary

This investigation focused on monitoring and analyzing Windows network connections using Microsoft Sysmon Event ID 3 and Wazuh.

The objective was to identify network activity, examine the processes responsible for connections, analyze source and destination IP addresses and ports, and distinguish legitimate network behavior from potentially suspicious activity.

The investigation confirmed that Sysmon successfully recorded network connection events and that Wazuh received and stored these events.

However, an important distinction was identified: although UDP/mDNS traffic was successfully collected and stored in Wazuh archives, it did not generate security alerts and therefore was not visible in the Threat Hunting graphical interface used during this investigation.

The observed network activity was consistent with legitimate system and laboratory operations.

## 2. Investigation Objectives

- Monitor Windows network connections.
- Analyze Sysmon Event ID 3.
- Identify processes associated with network activity.
- Examine source and destination IP addresses.
- Identify network protocols and ports.
- Verify centralized event collection in Wazuh.
- Examine Wazuh detection rules for network connections.
- Understand the difference between archived events and security alerts.

## 3. Tools and Technologies

- Wazuh 4.14
- Microsoft Sysmon
- Windows 11 Pro
- Ubuntu Server 24.04 LTS
- VirtualBox
- Linux command-line tools (`jq`, `grep`)

## 4. Evidence Collection

Sysmon Event ID 3 was used to collect network connection telemetry from the Windows endpoint.

Events were successfully forwarded to the Wazuh manager and verified in:

`/var/ossec/logs/archives/archives.json`

The collected information included:

- Process image and Process ID
- User account
- Network protocol
- Source IP address and port
- Destination IP address and port
- Connection initiation information

## 5. Network Activity Analysis

### 5.1 mDNS Traffic – UDP Port 5353

Several connections involving UDP port 5353 were observed.

Associated processes included:

- Google Chrome
- Steam Web Helper
- Windows Service Host (`svchost.exe`)

The traffic involved multicast addresses such as:

- IPv4: `224.0.0.251`
- IPv6: `ff02::fb`

These addresses are associated with Multicast DNS (mDNS), a protocol commonly used for local network service discovery.

The observed activity was consistent with legitimate local network discovery.

**Wazuh visibility and alert generation:**

The UDP/mDNS events were successfully collected and stored in `archives.json`. However, they did not generate security alerts.

As a result, these events were not displayed in the Threat Hunting graphical interface used during the investigation, which was showing alert data rather than the complete archived event stream.

This finding demonstrates the difference between event collection and alert generation in Wazuh.

**MITRE ATT&CK tag in the Sysmon events:**

The `RuleName` field of these events contained `technique_id=T1571,technique_name=Non-Standard Port` (see CASE002-01).

This tag comes from the Sysmon configuration, not from a Wazuh detection. Port 5353 is the standard mDNS port, and the traffic was consistent with local network discovery. The tag was therefore assessed as a false positive and not as evidence of T1571.

### 5.2 SSH Connection – TCP Port 22

An SSH network connection was identified:

- Source IP: `192.168.1.5`
- Source Port: `52132`
- Destination IP: `192.168.1.150`
- Destination Port: `22`
- Process: `ssh.exe`
- Protocol: TCP
- Initiated: True

The destination IP corresponds to the Ubuntu virtual machine hosting the Wazuh server.

This connection was part of authorized laboratory administration activity.

## 6. Wazuh Detection Analysis

The investigation confirmed that Wazuh received and stored Sysmon Event ID 3 events.

The following ruleset files were examined:

- `0595-win-sysmon_rules.xml`
- `0810-sysmon_id_3.xml`

Rule ID `61605` recognizes Sysmon Event ID 3 and assigns level 0.

Additional rules were identified for specific network behaviors, including:

- PowerShell network communications.
- Suspicious DCOM/RPC activity.
- LDAP activity.
- Windows administrative share access.
- Script-generated network activity.
- RDP and WinRM connections.

No corresponding network connection alerts were found in `alerts.json` for the activities examined.

The absence of alerts explains why the UDP/mDNS events were not displayed in the Threat Hunting interface during this investigation.

## 7. Findings

The investigation established that:

1. Sysmon successfully generated network connection telemetry.
2. Wazuh successfully received and stored the events.
3. UDP/mDNS traffic was present in the Wazuh archives.
4. UDP/mDNS traffic did not generate security alerts and was not visible in the Threat Hunting interface used during the investigation.
5. The SSH connection to the Ubuntu Wazuh server was authorized laboratory activity.
6. No security alerts were identified for the examined connections.
7. The T1571 tag on the mDNS events came from the Sysmon configuration and did not indicate malicious activity.

## 8. Conclusion

The investigation demonstrated successful endpoint network monitoring and centralized event collection using Sysmon and Wazuh.

A key technical finding was the distinction between archived events and security alerts.

Although UDP/mDNS traffic was successfully collected, it was not displayed in the Threat Hunting interface because it did not generate a security alert.

The observed network connections were consistent with legitimate system and laboratory activity.

No malicious activity was identified in the examined evidence.

## 9. Skills Demonstrated

- Windows network telemetry analysis.
- Sysmon Event ID 3 investigation.
- Network protocol and port analysis.
- Process attribution.
- IPv4 and IPv6 multicast traffic identification.
- Wazuh log analysis.
- Detection rule inspection.
- Understanding event archives versus security alerts.
- Basic security event triage.
- Evidence collection and documentation.

## 10. Evidence Files

Screenshots are stored in the case's `screenshots` directory.

Confirmed evidence files include:

- `CASE002-01-Sysmon-Network-Events.png`
- `CASE002-02-Wazuh-Network-Alerts.png`
- `CASE002-03-SSH-Network-Connection-Details.png`
- `CASE002-04-SSH-Network-Connection.png`
- `CASE002-05-mDNS-Network-Traffic.png`