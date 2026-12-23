# SOC Home Lab – Infrastructure Setup

## 1. Project Overview

This project documents the deployment of a personal Security Operations Center (SOC) home lab designed to develop practical Blue Team and SOC Analyst skills.

The primary objective is to build a controlled environment for security monitoring, log collection, threat detection, and incident investigation.

## 2. Lab Infrastructure

| Component | Configuration |
|---|---|
| SIEM Platform | Wazuh 4.14 |
| SIEM Server OS | Ubuntu Server 24.04 LTS |
| Endpoint OS | Windows 11 Pro |
| Endpoint Monitoring | Microsoft Sysmon |
| Endpoint Security Agent | Wazuh Agent 4.14 |
| Virtualization | Oracle VirtualBox 7.2 |
| CPU | AMD Ryzen 7 2700X |
| RAM | 16 GB |
| Storage | 1 TB SSD |
| Network | Bridged Adapter |

## 3. Implemented Features

- Wazuh All-in-One deployment.
- Windows endpoint enrollment.
- Successful communication between the endpoint and SIEM server.
- Sysmon installation and configuration.
- Windows Event Log collection.
- Sysmon Operational event collection.
- Centralized log storage in Wazuh archives.

## 4. Verification

The following activities were successfully verified:

- Wazuh services are running.
- Windows endpoint status is Active.
- Wazuh Agent communication is operational.
- Sysmon events are generated on Windows.
- Sysmon events are successfully received and stored by Wazuh.

## 5. Current Status

**Infrastructure deployment: COMPLETED**

**Endpoint monitoring: OPERATIONAL**

**Next milestone: First security investigation – Case 001.**

## 6. Learning Objectives

- Understand SIEM architecture.
- Analyze Windows security telemetry.
- Investigate process execution events.
- Identify suspicious activity.
- Develop incident investigation and reporting skills.