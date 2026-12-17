# Project 02 — Network Connection Detection & Investigation

## Project Overview

This project demonstrates a hands-on Security Operations Center (SOC) investigation using Sysmon endpoint telemetry and Wazuh SIEM.

The objective was to identify, investigate, and correlate outbound network connections with the processes responsible for initiating them.

A controlled outbound TCP connection was generated from a Windows 10 endpoint to `1.1.1.1` over port `443`. The resulting telemetry was investigated using Sysmon and validated in Wazuh.

## Project Objectives

- Analyze Windows network connection telemetry using Sysmon Event ID 3.
- Identify processes responsible for initiating network connections.
- Correlate network activity with process creation events using Sysmon Event ID 1.
- Investigate process ancestry and destination context.
- Validate endpoint telemetry ingestion into Wazuh.
- Document findings and distinguish suspicious behavior from confirmed malicious activity.

## Lab Environment

| Component | Configuration |
|---|---|
| Hypervisor | Oracle VirtualBox |
| Firewall / Gateway | pfSense — `192.168.56.1` |
| Windows Endpoint | Windows 10 — `192.168.56.101` |
| SIEM Server | Ubuntu Server / Wazuh — `192.168.56.10` |
| Testing Workstation | Kali Linux — `192.168.56.102` |
| Network | `SOC-LAB-LAN` |
| Endpoint Telemetry | Sysmon |
| SIEM Platform | Wazuh |

## Tools and Technologies

- Windows 10
- Sysmon
- Wazuh SIEM
- Windows PowerShell
- Ubuntu Server
- Kali Linux
- pfSense
- Oracle VirtualBox

## Investigation Scenario

A controlled outbound TCP connection was initiated from the Windows endpoint to:

| Attribute | Observed Value |
|---|---|
| Source IP | `192.168.56.101` |
| Destination IP | `1.1.1.1` |
| Destination Port | `443` |
| Protocol | TCP |
| Initiating Process | `powershell.exe` |
| Process ID | `9288` |

The objective was to investigate the connection in its process context and confirm that the associated endpoint telemetry reached Wazuh.

## Investigation Methodology

### 1. Endpoint and Agent Validation

- Verified Windows endpoint IP configuration.
- Confirmed Sysmon and Wazuh agent services were running.
- Verified that the Windows endpoint appeared as Active in Wazuh.

### 2. Baseline Network Telemetry

- Queried Sysmon Event ID 3.
- Examined existing endpoint network connections.
- Identified source and destination IP addresses, ports, protocols, and initiating processes.
- Established a baseline before generating controlled network activity.

### 3. Controlled Network Connection

- Generated a controlled TCP connection test to `1.1.1.1:443`.
- Retrieved the corresponding Sysmon Event ID 3 record.
- Identified the process responsible for initiating the connection.

### 4. Process Creation and Correlation

- Examined Sysmon Event ID 1 (Process Creation).
- Correlated Event ID 1 and Event ID 3 using ProcessGuid.
- Identified `RuntimeBroker.exe` as the recorded parent process of PowerShell.
- Recognized that the parent-child relationship warranted further investigation rather than an immediate malicious verdict.

### 5. Destination and Process Context

- Examined reverse DNS information for `1.1.1.1`, which returned `one.one.one.one`, associated with Cloudflare's public DNS service.
- Reviewed PowerShell command-line and process metadata.
- Examined the recorded parent process path and context.
- Documented the limitation that the historical parent process's own parent could not be resolved.

### 6. Wazuh Telemetry Validation

- Located the corresponding Sysmon Event ID 3 record in Wazuh archives.
- Verified that the endpoint network telemetry was received by the SIEM.
- Distinguished raw event ingestion from the generation of a security alert.

## Key Investigation Findings

| Investigation Area | Finding |
|---|---|
| Network Activity | Outbound TCP connection recorded |
| Initiating Process | `powershell.exe` |
| Destination | `1.1.1.1:443` |
| Process Correlation | Event ID 1 and Event ID 3 matched using ProcessGuid |
| Parent Process | `RuntimeBroker.exe` |
| Destination Context | Reverse DNS associated with Cloudflare |
| Wazuh Ingestion | Matching network event received |
| Malicious Activity | Not established |

## Analyst Assessment

The investigation identified a PowerShell process running under the `SOC-WINDOW10\socadmin` account that initiated an outbound TCP connection to `1.1.1.1:443`.

Sysmon Event ID 1 and Event ID 3 were correlated using ProcessGuid, establishing that both records related to the same process instance.

The recorded parent process, `RuntimeBroker.exe`, was unusual in this context and warranted further investigation. However, the available evidence did not establish malicious intent.

The PowerShell command line contained only the executable path. No matching child-process creation records were identified in the available Sysmon records. This does not rule out commands executed internally within PowerShell.

**Final Disposition: Inconclusive — no confirmed malicious activity identified.**

## Skills Demonstrated

- Windows endpoint telemetry analysis.
- Sysmon Event ID 1 and Event ID 3 investigation.
- ProcessGuid-based event correlation.
- Process ancestry investigation.
- Network connection analysis.
- Destination context and reverse DNS investigation.
- Wazuh SIEM telemetry ingestion validation.
- Evidence collection and documentation.
- Evidence-based incident assessment.

## Investigation Limitations

- The historical parent process of `RuntimeBroker.exe` could not be fully resolved.
- No matching child-process creation records were found in the available Sysmon records.
- The available evidence did not establish the intent behind the PowerShell connection.
- Destination attribution alone does not establish that the connection was benign.
- The investigation did not establish that a DNS query occurred over the recorded TCP connection.

## Conclusion

This project demonstrated how endpoint telemetry can be used to identify and investigate outbound network connections.

By correlating Sysmon process-creation and network-connection events, examining process ancestry, investigating destination context, and validating Wazuh ingestion, the investigation established a repeatable workflow for endpoint network analysis.

The key lesson was that network connections must be investigated in their process context. An unfamiliar parent-child relationship or external destination should prompt further investigation, not an unsupported malware verdict.

## Screenshots and Evidence

The investigation screenshots are available in the [`Screenshots/`](Screenshots/) directory.

| Screenshot | Evidence |
|---|---|
| 01 | VirtualBox lab overview |
| 02 | Windows endpoint IP configuration |
| 03 | Sysmon and Wazuh services |
| 04 | Wazuh agent active status |
| 05 | Sysmon Event ID 3 baseline |
| 06 | Wazuh Event ID 3 ingestion |
| 07 | Controlled network connection |
| 08 | Sysmon process creation investigation |
| 09 | Sysmon process/network correlation |
| 10 | Final investigation findings |
| 11 | Wazuh network event ingestion |

---

**Project Type:** Hands-on SOC Investigation

**Focus:** Endpoint Detection, Network Analysis, Process Correlation, SIEM Telemetry

**Tools:** Sysmon, Wazuh, Windows PowerShell, Ubuntu Server, VirtualBox, pfSense, Kali Linux