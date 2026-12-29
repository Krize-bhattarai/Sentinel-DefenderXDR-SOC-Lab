![Microsoft Sentinel & Defender XDR SOC Lab](assets/banner.webp)

# Microsoft Sentinel & Defender XDR — SOC Detection & Threat Hunting Lab

A hands-on detection engineering, threat hunting, and SOAR automation repository modeling enterprise SOC workflows across **Microsoft Sentinel** and **Microsoft Defender XDR**. Built around SC-200 operational patterns, least-privilege RBAC, ASIM normalization, and MITRE ATT&CK alignment.

---

## Architecture Overview

![SOC Lab Architecture](assets/architecture.webp)

### Key Capabilities Demonstrated
- **Unified Telemetry & ASIM Normalization:** Standardizing vendor-specific logs (Palo Alto, Okta, Linux SSH) using `_Im_Authentication` parsers for vendor-agnostic detections.
- **Cost & Data Tier Optimization:** Separating hot **Analytics tier** alerting from long-term **Data Lake tier** retention and **Summary Rules**.
- **Detection Engineering:** Authoring Scheduled & NRT analytics rules in Sentinel alongside entity-mapped Custom Detection rules in Defender XDR.
- **SOAR & Case Management:** Chaining Sentinel **Automation Rules** (triage, tagging, owner assignment, auto-closure) with **Azure Logic Apps Playbooks** (ServiceNow/Teams integration).
- **Cross-Workload Investigation:** Tracing attacks across Defender for Endpoint (`DeviceTimeline`, Live Response, Isolation), **Purview Audit / eDiscovery**, and **Microsoft Graph activity logs**.

---

## End-to-End Hunting & Automation Lifecycle

![Threat Hunting Lifecycle](assets/hunting-lifecycle.webp)

---

## Featured KQL Detections & Hunts

### 1. Vendor-Agnostic Password Spray (ASIM)
**MITRE ATT&CK:** `T1110.003` (Password Spraying)
```kql
_Im_Authentication(
    eventresult_in = dynamic(["Failure"]),
    starttime = ago(24h),
    endtime = now()
)
| summarize
    FailedAttempts = count(),
    DistinctTargetUsers = dcount(TargetUsername),
    Sources = make_set(EventProduct, 10)
  by SrcIpAddr
| where FailedAttempts >= 20 and DistinctTargetUsers >= 5
| order by FailedAttempts desc
```

### 2. Successful Sign-Ins Missing MFA (`leftanti` Join)
**MITRE ATT&CK:** `T1078` (Valid Accounts)
```kql
let SuccessfulLogons = SigninLogs
    | where TimeGenerated >= ago(24h) and ResultType == 0
    | project LogonTime = TimeGenerated, UserPrincipalName, IPAddress;
let MfaSatisfied = SigninLogs
    | where TimeGenerated >= ago(24h) and ResultType == 0 and AuthenticationRequirement == "multiFactorAuthentication"
    | distinct UserPrincipalName, IPAddress;
SuccessfulLogons
| join kind=leftanti MfaSatisfied on UserPrincipalName, IPAddress
```

### 3. Encoded PowerShell Execution (Defender XDR Custom Detection)
**MITRE ATT&CK:** `T1059.001` (PowerShell)
```kql
DeviceProcessEvents
| where Timestamp >= ago(1h)
| where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "FromBase64String")
| summarize arg_max(Timestamp, ProcessCommandLine, InitiatingProcessFileName) by DeviceId, DeviceName, AccountName
```

---

## RBAC & Least-Privilege Matrix
| Role | Primary SOC Responsibility |
| :--- | :--- |
| **Microsoft Sentinel Reader** | View incidents, alerts, and workbooks (read-only) |
| **Microsoft Sentinel Responder** | Triage, assign, tag, comment, and close incidents |
| **Microsoft Sentinel Automation Contributor** | Update automation rules without full workspace contributor rights |
| **Microsoft Sentinel Contributor** | Create data connectors, analytics rules, and workbooks |
| **View-Only Audit Logs** | Query Microsoft Purview Audit records for BEC/M365 investigations |

---

## Contact
- **GitHub:** [Krize-bhattarai](https://github.com/Krize-bhattarai)
