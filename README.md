# SOC Investigation Portfolio

Personal, evidence-based cybersecurity lab investigations and public-source threat research, documented in a SOC-style format. Each report describes the scope, evidence, analysis, conclusion, recommended next action, and limitations. All published evidence is sanitized; the projects are learning exercises, not professional employment claims.

## Completed investigations and research

| Project | Focus | Status |
| --- | --- | --- |
| [01 – Windows logon investigation](projects/01-windows-logon-investigation/README.md) | Windows Security logs, authentication triage, event correlation, incident documentation | Completed (guided personal lab) |
| [02 – Phishing email investigation](projects/02-phishing-email-investigation/README.md) | Simulated phishing triage, real Gmail header review, SPF/DKIM/DMARC, sender alignment, safe escalation | Completed (guided personal lab) |
| [03 – Rogue RDP threat intelligence and incident triage](projects/03-rogue-rdp-threat-intelligence/README.md) | Public-source threat intelligence, simulated endpoint/network evidence correlation, incident classification, defensive recommendations | Completed (guided research and simulation) |
| [04 – SIEM alert investigation: Microsoft 365 device-code phishing](projects/04-siem-device-code-phishing/README.md) | Simulated identity and mailbox log correlation, alert escalation, containment planning, SOC handover | Completed (guided research and simulation) |
| [05 – Citrix Endpoint Management cloud breach](projects/05-citrix-endpoint-management-breach/README.md) | Real-incident desk analysis (The Hacker News, 29 Dec 2026): CVE-2026-90436 exploitation, true-positive classification, credential exposure and rotation playbook, hunt design | Completed (public-source incident analysis) |
| [06 – Mistral AI Vibe sandbox breach](projects/06-mistral-vibe-sandbox-breach/README.md) | Real-incident desk analysis (The Hacker News, 28 Dec 2026): sandbox intrusion, code/secret exposure under uncertainty, log-retention and evidence analysis, secret-rotation hunt plan | Completed (public-source incident analysis) |
| [07 – Apache Software Foundation Syncope demo breach](projects/07-apache-syncope-demo-breach/README.md) | Real-incident desk analysis (The Hacker News, 30 Dec 2026): public demo admin credentials + CVE-2026-149407 command execution, demo-isolation and credential blast-radius analysis, hunt design | Completed (public-source incident analysis) |
| [08 – Splunk Cloud SOC lab: suspicious authentication](projects/08-splunk-authentication-investigation/README.md) | Synthetic log ingestion, SPL detection and saved reports, authentication timeline and scope analysis, two-panel monitoring dashboard | Completed (hands-on Splunk Cloud personal lab) |
| [09 – Splunk Cloud SOC lab: suspicious Office PowerShell](projects/09-splunk-powershell-endpoint-investigation/README.md) | Synthetic Sysmon-style process, network and file events; SPL parent-process detection, process identifier correlation, scope and SOC handover | Completed (guided hands-on Splunk Cloud lab) |
| [10 – Foxit Admin Console cross-tenant breach](projects/10-foxit-admin-console-breach/README.md) | Real-incident desk analysis (The Hacker News, 1 Jan 2027): cross-tenant authorization flaw, exposed integration credentials, service-principal sign-in blast radius and revocation playbook | Completed (public-source incident analysis) |

## Skills demonstrated

- Windows Event Viewer and Security log filtering (4624 / 4625)
- Authentication event triage and target-account correlation
- Interpreting logon type, failure codes and caller-process indicators
- Email-header triage and SPF, DKIM and DMARC interpretation
- Evidence-based incident classification, documentation and recommended escalation
- Public-source threat research and simulated endpoint/network evidence correlation
- Simulated SIEM identity and mailbox event correlation, containment planning and SOC handover
- True-positive / false-positive verdicts with explicit reasoning and unknowns
- Incident handling playbooks: triage, containment, eradication and hunt, recovery, lessons learned
- Credential and token exposure analysis, rotation planning, and detection/false-positive tuning
- Hands-on Splunk Cloud labs: CSV ingestion, SPL search and aggregation, detection logic, saved reports, dashboard, timeline and scope analysis
- Sysmon-style telemetry analysis: suspicious parent-child processes, process identifier correlation, network and file activity

No raw event exports, personal identifiers, credentials, or client data are included.
