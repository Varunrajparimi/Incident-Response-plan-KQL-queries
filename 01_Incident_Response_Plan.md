# Incident Response Plan (IRP)
**Organization:** [Your Company Name]  
**Document Version:** 1.0  
**Effective Date:** July 2026  
**Classification:** Internal – Restricted  
**Aligned with:** NIST SP 800-61 Rev. 2, ISO/IEC 27035, SOC L1 Playbooks

---

## 1. Purpose

This Incident Response Plan (IRP) establishes a structured, repeatable, and legally defensible process for detecting, analyzing, containing, eradicating, recovering from, and learning from cybersecurity incidents. It is designed to minimize impact, protect critical assets, and support the operational playbooks used by SOC Tier 1 analysts.

---

## 2. Scope

This plan applies to:
- All employees, contractors, and third parties
- All information systems, cloud environments, endpoints, networks, and data
- Security incidents of any severity (from phishing to ransomware)

---

## 3. Incident Definition

A **security incident** is any event that:
- Compromises confidentiality, integrity, or availability of systems/data
- Violates security policy
- Involves unauthorized access, malware, data exfiltration, or denial of service
- Requires response beyond normal operations

---

## 4. Incident Severity Classification

| Severity | Description | Examples | Response Time (Acknowledge) | Escalation |
|----------|-------------|---------|-----------------------------|----------|
| **Critical** | Severe business impact, active ransomware/wiper, data breach of regulated data, domain compromise | Ransomware encryption underway, Domain Admin compromise, confirmed data exfiltration of PII/PHI | ≤ 15 min | Immediate IR Lead + Executive |
| **High** | Confirmed compromise with potential for significant impact | Successful phishing with credential use, lateral movement, C2 beaconing | ≤ 30 min | L2 / IR Team |
| **Medium** | Suspicious activity requiring investigation | Failed password spray, suspicious PowerShell, anomalous login | ≤ 1 hour | L2 if confirmed |
| **Low** | Minor policy violation or clear false positive | Single failed login, known-benign tool | Best effort | Close or monitor |

---

## 5. Roles and Responsibilities

| Role | Primary Responsibilities |
|------|--------------------------|
| **SOC L1 Analyst** | 24×7 monitoring, triage using playbooks, initial containment (pre-approved), documentation, escalation |
| **SOC L2 / Incident Responder** | Deep investigation, advanced containment, forensics support, eradication planning |
| **Incident Commander (IC)** | Overall coordination for High/Critical incidents, communication, decision authority |
| **IT / Infrastructure** | Execute network isolation, system rebuilds, patching |
| **Identity Team** | Account disablement, password resets, conditional access changes |
| **Legal / Compliance** | Regulatory notification decisions, evidence handling guidance |
| **Communications / PR** | External and internal messaging |
| **Executive Sponsor** | Strategic decisions, resource allocation, regulatory reporting approval |

---

## 6. Incident Response Lifecycle (NIST SP 800-61)

### Phase 1: Preparation
- Maintain and test playbooks (the 55 SOC L1 playbooks)
- Ensure logging, EDR, SIEM (Microsoft Sentinel), and SOAR are operational
- Conduct tabletop exercises quarterly
- Maintain contact lists and escalation matrix
- Keep forensic toolkits and evidence handling procedures ready

### Phase 2: Detection & Analysis
- SOC L1 monitors alerts and executes the relevant Playbook
- Enrich IOCs, build timeline, classify severity
- Document everything in the ticketing system
- Escalate according to playbook criteria

### Phase 3: Containment
- **Short-term**: Isolate hosts (EDR), block IPs/domains, disable accounts, quarantine emails
- **Long-term**: Network segmentation, credential rotation, enhanced monitoring
- Preserve evidence before destructive actions

### Phase 4: Eradication
- Remove malware, persistence, backdoors
- Patch vulnerabilities used for initial access
- Reset all potentially compromised credentials
- Verify clean state with EDR scans and hunting queries

### Phase 5: Recovery
- Restore systems from clean backups
- Gradually return systems to production with heightened monitoring
- Validate business functionality
- Monitor for reinfection (minimum 7–14 days)

### Phase 6: Post-Incident Activity
- Lessons-learned meeting within 5 business days
- Update playbooks, detections, and controls
- Produce formal Incident Report
- Track metrics (MTTD, MTTR, false positive rate)

---

## 7. Communication Plan

| Audience | When | Method | Owner |
|----------|------|--------|-------|
| Internal SOC / IR Team | Immediately | Teams / War Room channel | Incident Commander |
| IT & Identity Teams | As needed for containment | Ticket + direct call | L1 / L2 |
| Management / CISO | High/Critical within 1 hour | Secure email / call | IC |
| Legal / Compliance | Potential breach or regulated data | Direct notification | IC + CISO |
| External (Customers, Regulators, Law Enforcement) | As required by law/policy | Formal channels only | Legal + Communications |

**Golden Rule:** Never communicate externally without Legal and Communications approval.

---

## 8. Evidence Handling

- Prefer **EDR isolation** over powering off systems
- Document chain of custody for any physical or disk evidence
- Collect volatile data (memory) before reboot when possible
- Store evidence in write-protected or hashed form
- Retain according to legal hold and retention policy

---

## 9. Escalation Matrix

| Condition | Escalate To | Timeframe |
|-----------|-------------|-----------|
| Confirmed ransomware / wiper | IR Lead + Executive | Immediate |
| Privileged account compromise | L2 + Identity + IC | Immediate |
| Data exfiltration of sensitive/regulated data | IC + Legal + Compliance | Immediate |
| Analyst uncertainty | L2 | Within 30–60 min |
| Media or regulatory interest | IC + Communications + Legal | Immediate |

---

## 10. Metrics & Continuous Improvement

Track and review monthly:
- Mean Time to Detect (MTTD)
- Mean Time to Respond / Contain (MTTR)
- Percentage of incidents handled by L1 without escalation
- False Positive rate of detections
- Playbook usage and effectiveness

---

## 11. Related Documents

- SOC L1 Incident Response Playbooks (PB-001 to PB-055)
- Incident Detection Guide with KQL Queries
- Evidence Handling Procedure
- Business Continuity / Disaster Recovery Plan
- Data Breach Notification Procedure

---

**Document Owner:** CISO / Head of Security Operations  
**Review Cycle:** Annual or after major incidents  
**Approval:** ___________________________ Date: ____________

*This plan is a living document and must be customized to your organization’s legal, regulatory, and operational requirements.*
