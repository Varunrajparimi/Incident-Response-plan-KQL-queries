# Incident Detection Guide – Real-World KQL Queries
**For Microsoft Sentinel / Microsoft Defender XDR**  
**Aligned with SOC L1 Playbooks (PB-001 to PB-055)**  
**Version:** 1.0 | July 2026

---

## How to Use This Guide

- Copy the KQL queries into **Microsoft Sentinel → Logs** or **Microsoft Defender → Advanced Hunting**
- Adjust time ranges (`ago(1h)`, `ago(24h)`, etc.) and thresholds to your environment
- Convert high-value queries into **Analytics Rules** (Scheduled or NRT)
- Always tune for false positives (add exclusions for known admin tools, VPN ranges, etc.)

**Required Tables (most common):**
- `SigninLogs` / `AADNonInteractiveUserSignInLogs`
- `SecurityEvent` / `DeviceProcessEvents` / `DeviceNetworkEvents`
- `EmailEvents` / `EmailAttachmentInfo`
- `AuditLogs`
- `DeviceFileEvents` / `DeviceEvents`

---

## 1. Phishing & Email Threats (PB-001, PB-002, PB-042)

### 1.1 Suspicious Phishing Emails (Subject + External Sender)
```kql
EmailEvents
| where TimeGenerated > ago(24h)
| where EmailDirection == "Inbound"
| where Subject has_any ("invoice", "payment", "urgent", "verify your account", "action required", "password expire", "document shared")
| where SenderFromDomain !in ("microsoft.com", "microsoftonline.com", "google.com", "linkedin.com")
| summarize Count = count(), Recipients = dcount(RecipientEmailAddress) by SenderFromAddress, SenderFromDomain, Subject
| where Count >= 3
| order by Count desc
```

### 1.2 Malicious Attachment Delivery
```kql
EmailAttachmentInfo
| where TimeGenerated > ago(24h)
| where FileType in ("exe", "js", "vbs", "hta", "iso", "img", "docm", "xlsm", "lnk")
| join kind=inner (
    EmailEvents
    | where EmailDirection == "Inbound"
) on NetworkMessageId
| project TimeGenerated, SenderFromAddress, RecipientEmailAddress, FileName, FileType, FileSize, Subject, ThreatTypes
```

### 1.3 New Inbox Rule (Common BEC / Account Takeover Persistence)
```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| extend User = tostring(UserId)
| project TimeGenerated, User, Operation, ClientIP, ResultStatus
| order by TimeGenerated desc
```

---

## 2. Identity Attacks (PB-005, PB-006, PB-023, PB-024, PB-053)

### 2.1 Password Spray Detection
```kql
let threshold = 15;
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053", "50055", "50056")  // Invalid credentials / locked
| summarize 
    FailedAttempts = count(),
    DistinctUsers = dcount(UserPrincipalName),
    Users = make_set(UserPrincipalName, 20),
    Apps = make_set(AppDisplayName)
  by IPAddress, bin(TimeGenerated, 15m)
| where DistinctUsers >= threshold
| order by DistinctUsers desc
```

### 2.2 Brute Force followed by Success
```kql
let failThreshold = 8;
let timeWindow = 30m;
SigninLogs
| where TimeGenerated > ago(2h)
| summarize 
    Failed = countif(ResultType != "0"),
    Success = countif(ResultType == "0"),
    IPs = make_set(IPAddress),
    Locations = make_set(Location)
  by UserPrincipalName, bin(TimeGenerated, timeWindow)
| where Failed >= failThreshold and Success > 0
| project UserPrincipalName, Failed, Success, IPs, Locations
```

### 2.3 Impossible Travel (Simple Version)
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == "0"
| extend Country = tostring(LocationDetails.countryOrRegion)
| where isnotempty(Country)
| summarize Countries = make_set(Country), IPs = make_set(IPAddress), 
            First = min(TimeGenerated), Last = max(TimeGenerated)
  by UserPrincipalName, bin(TimeGenerated, 1h)
| where array_length(Countries) > 1
| extend TravelMinutes = datetime_diff('minute', Last, First)
| where TravelMinutes < 60
| project UserPrincipalName, Countries, IPs, TravelMinutes, First, Last
```

### 2.4 Sign-in from New Country (Baseline)
```kql
let baseline = SigninLogs
| where TimeGenerated between (ago(30d) .. ago(1d))
| where ResultType == "0"
| summarize KnownCountries = make_set(tostring(LocationDetails.countryOrRegion)) by UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == "0"
| extend Country = tostring(LocationDetails.countryOrRegion)
| join kind=leftouter baseline on UserPrincipalName
| where Country !in (KnownCountries) and isnotempty(Country)
| project TimeGenerated, UserPrincipalName, Country, IPAddress, AppDisplayName, DeviceDetail
```

---

## 3. Malware & Execution (PB-003, PB-008, PB-030, PB-043)

### 3.1 Suspicious / Encoded PowerShell
```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where FileName in ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any (
    "-EncodedCommand", "-enc ", "-e ", "IEX", "Invoke-Expression",
    "DownloadString", "DownloadFile", "FromBase64String", 
    "Net.WebClient", "Bypass", "-nop", "-w hidden"
)
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName, ReportId
| order by Timestamp desc
```

### 3.2 Living-off-the-Land Binaries (LOLBins) Abuse
```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where FileName in ("certutil.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "cmstp.exe", "bitsadmin.exe")
| where ProcessCommandLine has_any ("http", "https", "-decode", "-urlcache", "javascript:", "vbscript:", "ActiveXObject")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

### 3.3 Script Execution from Temp / Downloads
```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where FileName in ("wscript.exe", "cscript.exe", "mshta.exe")
| where FolderPath has_any (@"\Temp\", @"\Downloads\", @"\AppData\Local\Temp")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine
```

---

## 4. Credential Dumping & Privilege Escalation (PB-007, PB-009)

### 4.1 LSASS Access (Potential Credential Dumping)
```kql
DeviceEvents
| where Timestamp > ago(24h)
| where ActionType == "OpenProcessApiCall" or ActionType == "ProcessAccessed"
| where FileName =~ "lsass.exe"
| where InitiatingProcessFileName !in ("csrss.exe", "wininit.exe", "services.exe", "MsMpEng.exe", "MsSense.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```

### 4.2 Known Credential Dumping Tools
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessCommandLine has_any ("mimikatz", "sekurlsa", "lsadump", "procdump", "comsvcs.dll", "MiniDump", "nanodump")
   or FileName has_any ("mimikatz", "procdump", "lazagne", "sharpdump")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

### 4.3 Privileged Group Membership Changes
```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has_any ("Add member to role", "Add member to group")
| extend Target = tostring(TargetResources[0].userPrincipalName)
| extend RoleOrGroup = tostring(TargetResources[0].displayName)
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| where RoleOrGroup has_any ("Global Administrator", "Privileged Role Administrator", "Domain Admins", "Enterprise Admins", "Schema Admins")
| project TimeGenerated, Actor, Target, RoleOrGroup, Result
```

---

## 5. Lateral Movement & C2 (PB-010, PB-011, PB-018)

### 5.1 Suspicious Remote Service / PsExec Style Activity
```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where FileName in ("psexec.exe", "psexec64.exe", "paexec.exe", "remcom.exe")
   or (FileName == "sc.exe" and ProcessCommandLine has "\\\\" and ProcessCommandLine has "create")
   or (FileName == "wmic.exe" and ProcessCommandLine has "/node:" and ProcessCommandLine has "process call create")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

### 5.2 Unusual Outbound Connections (Potential C2)
```kql
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where RemoteIPType == "Public"
| where InitiatingProcessFileName in ("powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| summarize ConnectionCount = count(), RemoteIPs = make_set(RemoteIP), Ports = make_set(RemotePort)
  by DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, bin(Timestamp, 1h)
| where ConnectionCount > 5
| order by ConnectionCount desc
```

---

## 6. Ransomware Indicators (PB-004, PB-032)

### 6.1 Mass File Encryption / Ransomware Behavior
```kql
DeviceFileEvents
| where Timestamp > ago(1h)
| where ActionType in ("FileCreated", "FileRenamed")
| where FileName endswith_cs ".encrypted" or FileName endswith_cs ".locked" 
   or FileName has_any (".crypt", ".cry", ".onion", "README", "HOW_TO_DECRYPT", "RECOVERY")
| summarize FileCount = count(), Extensions = make_set(FileName) by DeviceName, InitiatingProcessFileName, bin(Timestamp, 5m)
| where FileCount > 20
```

### 6.2 Shadow Copy / Backup Deletion (Classic Ransomware Prep)
```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where ProcessCommandLine has_any (
    "vssadmin delete shadows", "vssadmin resize shadowstorage",
    "wmic shadowcopy delete", "bcdedit /set {default} recoveryenabled no",
    "wbadmin delete catalog", "wbadmin delete systemstatebackup"
)
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

---

## 7. Persistence (PB-026, PB-027, PB-028)

### 7.1 New Scheduled Task (Suspicious)
```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where FileName in ("schtasks.exe", "powershell.exe")
| where ProcessCommandLine has_any ("/create", "Register-ScheduledTask", "New-ScheduledTask")
| where ProcessCommandLine has_any ("powershell", "cmd", "wscript", "mshta", "http", "temp", "appdata")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

### 7.2 New Service Installation
```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 7045   // New service installed
| project TimeGenerated, Computer, Account, ServiceName = EventData, ServiceFileName = EventData
```

---

## 8. Quick Hunting Queries for L1 Analysts

### Active Alerts Summary (Last 24h)
```kql
SecurityAlert
| where TimeGenerated > ago(24h)
| summarize Count = count() by AlertName, AlertSeverity
| order by Count desc
```

### Top Failed Sign-ins by IP
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType != "0"
| summarize Failures = count(), Users = dcount(UserPrincipalName) by IPAddress, Location
| where Failures > 10
| order by Failures desc
```

---

## Recommended Next Steps

1. Test each query in your environment and tune thresholds.
2. Convert the most valuable ones into **Scheduled Analytics Rules** in Sentinel.
3. Map each rule to the corresponding Playbook (PB-xxx) in the alert description.
4. Create a **Watchlist** for known-good admin tools, VPN ranges, and service accounts to reduce noise.
5. Review false positives weekly with the Detection Engineering team.

---

**Document Owner:** SOC Detection Engineering / Threat Hunting  
**Last Updated:** July 2026

*These queries are production-ready starting points. Always validate and customize them for your specific data sources, naming conventions, and risk appetite.*
