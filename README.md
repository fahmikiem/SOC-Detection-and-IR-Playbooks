# SOC Detection Queries & Tier 1 Incident Response Playbooks

A collection of sanitized threat-hunting queries and structured Tier 1 Security Operations Center (SOC) triage workflows designed for SIEM (Google SecOps / Chronicle) and EDR (CrowdStrike Falcon) environments.

---

## 🎯 Purpose
Modern SOC operations require fast, repeatable triage methodologies to separate benign administrative activity from genuine security threats while minimizing alert fatigue. This repository documents practical investigation checklists and Unified Data Model (UDM) hunting logic.

---

## 🔍 Sample Google SecOps (Chronicle SIEM) UDM Hunting Queries

### 1. Suspicious Process Execution via Script Interpreters / LOLBins
Detects endpoints spawning encoded PowerShell or shadow-copy deletion utilities (`vssadmin`, `wbadmin`) commonly associated with ransomware staging and defense evasion.
```yaral
metadata.event_type = "PROCESS_LAUNCH"
AND (
  target.process.command_line = /powershell.*(-enc|-encodedcommand|-nop|-w hidden)/ nocase
  OR target.process.command_line = /vssadmin.*delete\s+shadows/ nocase
  OR target.process.command_line = /wbadmin.*delete\s+catalog/ nocase
)
```

### 2. Potential Data Exfiltration / Unauthorized Cloud & AI Uploads
Monitors outbound HTTP/DNS telemetry for large file transfers or access to unapproved external file-sharing and public AI platforms.
```yaral
metadata.event_type = "NETWORK_HTTP"
AND (
  target.hostname = /mega\.nz|mediafire\.com|wetransfer\.com|anonfiles/ nocase
  OR network.sent_bytes > 52428800
)
```

### 3. Suspicious Disk Image (`.img` / `.iso`) File Execution
Tracks users mounting or opening downloaded disk image archives, a frequent initial-access vector to bypass Mark-of-the-Web (MotW) controls.
```yaral
metadata.event_type = "FILE_CREATION"
AND target.file.full_path = /\.(img|iso|vhd|vhdx)$/ nocase
```

---

## 📋 Tier 1 SOC Alert Triage Workflow (SOP)

1. **Initial Alert Validation:**
   - Review alert severity, MITRE ATT&CK tactic/technique mapping, and affected asset criticality.
   - Check historical alerts for the same host or user account to identify recurring false positives or multi-stage activity.
2. **Host & Process Tree Investigation (EDR):**
   - Inspect parent-child process relationships (e.g., `explorer.exe` or browser spawning `cmd.exe` / `powershell.exe`).
   - Verify binary reputation, digital signature status, and file hash (`SHA-256`) against threat intelligence feeds.
3. **Network & User Context Correlation (SIEM):**
   - Correlate outbound DNS queries, destination IPs, and user login timestamps/locations.
   - Validate whether the action aligns with authorized IT maintenance or standard user behavior.
4. **Containment, Escalation & Documentation:**
   - **False Positive / Benign:** Document evidence, close the ticket with clear justification, and recommend rule tuning if noisy.
   - **True Positive / Suspicious:** Isolate host if active C2/ransomware behavior is confirmed, escalate to Tier 2 / MSSP with full IOC timeline, and conduct structured shift handover.

---

## ⚠️ Disclaimer
All queries, hostnames, and workflows in this repository are generalized educational templates containing zero proprietary or confidential organizational data.
