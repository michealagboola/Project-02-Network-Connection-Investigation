Project 02 — Network Connection Detection & Investigation
1. Project Overview
This project demonstrates endpoint network-connection monitoring and investigation using Sysmon, Windows Event Logs, and Wazuh SIEM.

The objective was to identify an outbound network connection, correlate it with the process responsible, examine the destination, investigate process ancestry and child activity, and verify that the telemetry reached the Wazuh manager.

2. Lab Environment
Component	Configuration
Endpoint	Windows 10 — SOC-WINDOW10
Endpoint IP	192.168.56.101
SIEM	Wazuh
Wazuh manager	192.168.56.10
Network monitoring	Sysmon
Attacker/test machine	Kali Linux
Virtualization	Oracle VirtualBox
Lab network	SOC-LAB-LAN
3. Investigation Scenario
A controlled outbound TCP connection was generated from the Windows endpoint to 1.1.1.1 on destination port 443.

The objective was to determine:

Which process initiated the connection?

Which user owned the process?

What was the process's parent?

What destination was contacted?

Did Wazuh receive the corresponding telemetry?

4. Evidence Collection
4.1 Sysmon Network Connection — Event ID 3
The endpoint recorded the following network activity:

Field	Observed value
Process	powershell.exe
Process ID	9288
ProcessGuid	{fc8b2b4d-71df-6b23-9c01-000000002d00}
User	SOC-WINDOW10\socadmin
Protocol	TCP
Initiated	True
Source IP	192.168.56.101
Source port	49328
Destination IP	1.1.1.1
Destination port	443
4.2 Process Creation — Event ID 1
The matching process-creation record identified:

Image: powershell.exe

User: SOC-WINDOW10\socadmin

Integrity level: High

Command line: PowerShell executable only

Parent image: RuntimeBroker.exe

Parent PID: 7152

Parent command line: RuntimeBroker.exe -Embedding

The ProcessGuid matched the network-connection event, establishing that the same PowerShell process instance was responsible for the recorded connection.

4.3 Destination Investigation
A reverse DNS lookup of 1.1.1.1 returned:

one.one.one.one

This hostname is associated with Cloudflare's public DNS service.

The destination was therefore consistent with Cloudflare infrastructure. However, the connection's use of TCP port 443 does not independently establish that a DNS query occurred.

A current TCP connection lookup returned no results. This was consistent with the connection no longer being active when the check was performed.

4.4 Process Ancestry
The recorded parent of PowerShell was:

RuntimeBroker.exe

The executable was located at:

C:\Windows\System32\RuntimeBroker.exe

Its command line was:

C:\Windows\System32\RuntimeBroker.exe -Embedding

This parent-child relationship was considered unusual enough to warrant further investigation.

The parent process's parent PID could not be reliably resolved after the process had terminated. The historical process relationship was therefore not fully reconstructed.

4.5 Child-Process Investigation
Sysmon Event ID 1 records were searched for child processes associated with the PowerShell ProcessGuid.

No matching child-process creation events were found in the available records.

This does not establish that PowerShell executed no commands. PowerShell can execute commands internally without launching separate executable processes.

4.6 Wazuh Telemetry Validation
The corresponding network event was located in Wazuh archives.

The following fields matched the Windows Sysmon record:

ProcessGuid

Process ID

Source IP

Destination IP

Destination port

Protocol

This confirmed successful forwarding and ingestion of the network event into Wazuh.

The event was verified in the archive. This should not be represented as a Wazuh security alert unless a corresponding alert record is independently identified.

5. Investigation Findings
Investigation area	Finding
Network connection	Outbound TCP connection recorded
Initiating process	powershell.exe
Process correlation	Event ID 1 and Event ID 3 matched by ProcessGuid
Destination context	Reverse DNS associated with Cloudflare
Parent process	RuntimeBroker.exe
Child processes	No matching creation events found
Wazuh ingestion	Matching event received
Malicious activity	Not established
6. Analyst Assessment
The investigation identified a PowerShell process running under the SOC-WINDOW10\socadmin account that initiated an outbound TCP connection to 1.1.1.1:443.

Sysmon Event ID 1 and Event ID 3 were correlated using ProcessGuid, providing evidence that both records related to the same process instance.

Reverse DNS associated the destination with Cloudflare's public DNS service. The recorded parent process, RuntimeBroker.exe, was unusual in this context and warranted additional investigation.

However, the available evidence did not establish malicious intent. The command line contained only the PowerShell executable, and no matching child-process creation records were identified.

The corresponding network event was successfully received by Wazuh, demonstrating endpoint-to-SIEM telemetry visibility.

Final disposition: Inconclusive — no confirmed malicious activity identified.

7. Skills Demonstrated
Sysmon Event ID 1 process-creation analysis.

Sysmon Event ID 3 network-connection analysis.

ProcessGuid-based event correlation.

Process ancestry investigation.

Command-line and executable analysis.

Reverse DNS investigation.

Wazuh agent telemetry validation.

Evidence-based incident assessment.

Recognition of investigation limitations.

8. Limitations
The historical parent process chain could not be fully reconstructed.

No application-level evidence established the exact content of the network communication.

No matching child-process creation events were identified.

Destination attribution alone cannot establish the legitimacy of the initiating process.

Wazuh archive ingestion was verified, but a corresponding security alert was not established.

9. Conclusion
This project demonstrated how endpoint telemetry can be used to identify and investigate outbound network connections.

By correlating Sysmon process-creation and network-connection events, examining process ancestry, investigating destination context, and validating Wazuh ingestion, the investigation established a repeatable workflow for endpoint network analysis.

The key lesson was that network connections must be investigated in their process context. An unfamiliar parent-child relationship or external destination should prompt further investigation, not an unsupported malware verdict.