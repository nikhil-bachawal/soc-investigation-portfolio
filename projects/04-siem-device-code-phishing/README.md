# SIEM Alert Investigation: Microsoft 365 Device-Code Phishing

**Scope:** Guided personal SOC exercise, using simulated Microsoft Entra ID, email and Microsoft 365 audit events inspired by public threat intelligence. No live tenant, real victim or production SIEM was accessed.

## Executive summary
An unusual device-code authentication was flagged for an employee who normally signs in from Paris using a managed laptop. Correlation with an external meeting invitation, the employee's confirmation and subsequent token activity supported escalation to high severity. Follow-on mailbox and device events confirmed unauthorized account activity in the simulated scenario.

## Evidence timeline (UTC)

| Time | Source | Observation |
|---|---|---|
| 09:58 | Email gateway | External meeting invitation delivered |
| 10:02 | URL protection | Invitation link clicked |
| 10:10 | Entra ID | Normal managed-device login |
| 10:15 | Entra ID | Successful unusual device-code authentication |
| 10:17 | Entra ID | Non-interactive token sign-in from same unfamiliar hosting IP |
| 10:19 | M365 audit | Access to 32 messages |
| 10:21 | M365 audit | Inbox rule created to hide invoice messages |
| 10:23 | Entra ID audit | Unrecognized device registered |
| 10:25 | Monitoring | No outbound mail or file downloads observed |

## Analysis and decision
A successful device-code authentication alone does not establish compromise. The user's denial of initiating the login, the preceding phishing invitation, correlated token activity and unauthorized mailbox changes support high-severity escalation.

The accessed messages require review. Data exfiltration, fraud and persistent access via a Primary Refresh Token remain unconfirmed.

## Recommended response
1. Temporarily disable the affected account and revoke sessions and refresh tokens.
2. Preserve relevant audit evidence, disable the unauthorized device and remove the malicious mailbox rule.
3. Reset credentials, review authentication methods and restore secure MFA.
4. Hunt for other invitation recipients, suspicious sign-ins and matching device registrations.
5. Restrict unnecessary device-code authentication and evaluate IP blocking where appropriate.
6. Re-enable the account only after remediation and validation. Assess any applicable data-breach reporting obligations with the responsible team.

## Proposed SIEM detection
Correlate unusual successful device-code authentication with subsequent suspicious token sign-ins, mailbox-rule changes or device registration for the same identity. Compare against normal device and location patterns. Validate with the user and reduce false positives from legitimate device authentication. This is proposed detection logic, not a deployed or tested SIEM rule.

## References
- [Microsoft Security Blog: Unmasking EvilTokens](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)
- [The Hacker News: Microsoft takes down EvilTokens](https://thehackernews.com/2026/09/microsoft-takes-down-eviltokens-device.html)

**Skills practiced:** Alert triage, identity-log correlation, threat intelligence, incident escalation, containment planning and SOC handover.
