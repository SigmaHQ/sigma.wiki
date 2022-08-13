# Logsources
this is a summary of the logsource used in the rules to help understand them better

Warning: This is a verison in progress

Please feel free to complete or correct it

# Application folder

|Product | Logsource | Event |
|--------|-----------|-------|
| |category: antivirus|antivirus detection message (format depends on the editor)
|django |category: application<br>product: django
|python |category: application<br>product: python
|rpc_firewall |product: rpc_firewall<br>category: application
|ruby_on_rails |category: application<br>product: ruby_on_rails
|spring |category: application<br>product: spring
|sql |category: application<br>product: sql

# Cloud folder

|Product | Logsource | Event |
|--------|-----------|-------|
|Aws |product: aws<br>service: cloudtrail
|Azure |product: azure<br>service: activitylogs
|Azure |product: azure<br>service: signinlogs
|Gcp |product: gcp<br>service: gcp.audit
|Gworkspace|product: google_workspace<br>service: google_workspace.admin
|M365|product: m365<br>service: threat_management
|Okta|product: okta<br>service: okta
|Onelogin|product: onelogin<br>service: onelogin.events

# Linux folder

|Product | Logsource | Event |
|--------|-----------|-------|
|Linux |category: file_create<br>product: linux
|Linux |category: network_connection<br>product: linux| EventID: 3<br>service: sysmon
|Linux |category: process_creation<br>product: linux| EventID: 1<br>service: sysmon
|Linux |product:linux | any logs
|Linux |product: linux<br>service: auditd | auditd.log
|Linux |product: linux<br>service: auth| auth.log
|Linux |product: linux<br>service: clamav
|Linux |product: linux<br>service: cron
|Linux |product: linux<br>service: guacamole
|Linux |product: linux<br>service: modsecurity
|Linux |product: linux<br>service: sudo
|Linux |product: linux<br>service: sshd
|Linux |product: linux<br>service: syslog 
|Linux |product: linux<br>service: vsftpd


# Macos folder

|Product | Logsource | Event |
|--------|-----------|-------|
|Macos |category: file_event<br>product: macos 
|Macos |category: process_creation<br>product: macos

# Network folder

|Product | Logsource | Event |
|--------|-----------|-------|
|Cisco |product: cisco<br>service: aaa<br>category: accounting
| |category: dns
| |category: firewall 
|Zeek |product: zeek<br>service: dce_rpc 
|Zeek |product: zeek<br>service: dns
|Zeek |product: zeek<br>service: http
|Zeek |product: zeek<br>service: kerberos
|Zeek |product: zeek<br>service: rdp
|Zeek |product: zeek<br>service: smb_files
|Zeek |product: zeek<br>service: x509
| |category: proxy
| |category: webserver

# Windows folder

|Product | Logsource | Event |
|--------|-----------|-------|
|windows|category: clipboard_capture<br>product: windows|EventID: 24<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: create_remote_thread<br>product: windows|EventID: 8<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: create_stream_hash<br>product: windows|EventID: 15<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: dns_query<br>product: windows|EventID: 22<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: driver_load<br>product: windows|EventID: 6<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: file_change<br>product: windows|EventID: 2<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: file_delete<br>product: windows|EventID:<br> - 23<br> - 26<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: file_event<br>product: windows|EventID: 11<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: image_load<br>product: windows|EventID: 7<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: network_connection<br>product: windows|EventID: 3<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: pipe_created<br>product: windows|EventID:<br> - 17<br> - 18<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: process_access<br>product: windows|EventID: 10<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: process_creation<br>product: windows|EventID: 1<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: process_tampering<br>product: windows|EventID: 25<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: process_termination<br>product: windows|EventID: 5<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: ps_classic_provider_start<br>product: windows|EventID: 600<br>Channel: Windows PowerShell
|windows|category: ps_classic_script<br>product: windows|EventID: 800<br>Channel: Windows PowerShell
|windows|category: ps_classic_start<br>product: windows|EventID: 400<br>Channel: Windows PowerShell
|windows|category: ps_module<br>product: windows|EventID: 4103<br>Channel: Microsoft-Windows-PowerShell/Operational
|windows|category: ps_script<br>product: windows|EventID: 4104<br>Channel: Microsoft-Windows-PowerShell/Operational
|windows|category: raw_access_thread<br>product: windows|EventID: 9<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: registry_add<br>product: windows|EventID: 12<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: registry_delete<br>product: windows|EventID: 12<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: registry_event<br>product: windows|EventID: <br> - 12<br> - 13<br> - 14<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: registry_rename<br>product: windows|EventID: 14<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: registry_set<br>product: windows|EventID: 13<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: sysmon_error<br>product: windows|EventID: 255<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: sysmon_status<br>product: windows|EventID: <br> - 4<br> - 16<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|category: wmi_event<br>product: windows|EventID: <br>- 19<br> - 20<br> - 21<br>Channel: Microsoft-Windows-Sysmon/Operational
|windows|product: windows<br>service: application|Channel:<br> - Application
|windows|product: windows<br>service: applocker|Channel:<br> - Microsoft-Windows-AppLocker/MSI and Script<br> - Microsoft-Windows-AppLocker/EXE and DLL<br> - Microsoft-Windows-AppLocker/Packaged app-Deployment<br> - Microsoft-Windows-AppLocker/Packaged app-Execution
|windows|product: windows<br>service: bits-client|Channel:<br> - Microsoft-Windows-Bits-Client/Operational
|windows|product: windows<br>service: codeintegrity-operational|Channel:<br> - Microsoft-Windows-CodeIntegrity/Operational
|windows|product: windows<br>service: dhcp|Channel:<br> - Microsoft-Windows-DHCP-Server/Operational
|windows|product: windows<br>service: dns-server|Channel:<br> - DNS Server
|windows|product: windows<br>service: driver-framework|Channel:<br> - Microsoft-Windows-DriverFrameworks-UserMode/Operational
|windows|product: windows<br>service: firewall-as|Channel:<br> - Microsoft-Windows-Windows Firewall With Advanced Security/Firewall
|windows|product: windows<br>service: ldap_debug|Channel:<br> - Microsoft-Windows-LDAP-Client/Debug
|windows|product: windows<br>service: microsoft-servicebus-client|Channel:<br> - Microsoft-ServiceBus-Client
|windows|product: windows<br>service: msexchange-management|Channel:<br> - MSExchange Management
|windows|product: windows<br>service: ntlm|Channel:<br> - Microsoft-Windows-NTLM/Operational
|windows|product: windows<br>service: powershell|Channel:<br> - Microsoft-Windows-PowerShell/Operational
|windows|product: windows<br>service: powershell-classic|Channel:<br> - Windows PowerShell
|windows|product: windows<br>service: printservice-admin|Channel:<br> - Microsoft-Windows-PrintService/Admin
|windows|product: windows<br>service: printservice-operational|Channel:<br> - Microsoft-Windows-PrintService/Operational
|windows|product: windows<br>service: security|Channel:<br>- Security
|windows|product: windows<br>service: security-mitigations|Channel:<br> - Microsoft-Windows-Security-Mitigations/Kernel Mode<br> - Microsoft-Windows-Security-Mitigations/User Mode
|windows|product: windows<br>service: smbclient-security|Channel:<br> - Microsoft-Windows-SmbClient/Security
|windows|product: windows<br>service: sysmon|Channel:<br> - Microsoft-Windows-Sysmon/Operational
|windows|product: windows<br>service: system|Channel:<br> - System
|windows|product: windows<br>service: taskscheduler|Channel:<br>  - Microsoft-Windows-TaskScheduler/Operational
|windows|product: windows<br>service: terminalservices-localsessionmanager|Channel:<br> - Microsoft-Windows-TerminalServices-LocalSessionManager/Operational
|windows|product: windows<br>service: windefend|Channel:<br> - Microsoft-Windows-Windows Defender/Operational
|windows|product: windows<br>service: wmi|Channel:<br> - Microsoft-Windows-WMI-Activity/Operational
