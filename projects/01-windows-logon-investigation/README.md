# Windows Logon Investigation

*Personal SOC practice project 01 (guided lab) | Completed 26 December 2026*

## Executive summary

I investigated Windows Security events on my personal computer to determine whether a failed authentication was followed by a successful login from the same user. The available evidence supported a low-severity local authentication failure. I found no matching successful user logon after the failure in the investigated time window and did not classify the event as a brute-force attack.

## Scope and tools

- **Tool:** Windows Event Viewer
- **Data source:** Windows Logs > Security
- **Event IDs:** 4624 (successful logon) and 4625 (failed logon)
- **Scope:** One personally authorized Windows endpoint, a seven-day failure search and a targeted 20-minute correlation window.
- **Privacy:** Account and host identifiers have been anonymized; the timeline uses relative offsets to avoid publishing personal activity patterns.

## 1. Detection and evidence collection

An initial 24-hour filter for events 4624 and 4625 returned 112 matches. The 4625-only filter returned no entries in that initial period. Extending the failed-logon search to seven days revealed one 4625 event. I also reviewed a sample 4624 service logon with logon type 5, NT AUTHORITY\SYSTEM as the new logon identity, and services.exe as the process, consistent with normal Windows service activity.

## 2. Investigating the failed authentication

| Field | Observation |
| --- | --- |
| Target account | ACCOUNT-A (local user on HOST-A) |
| Logon type | 2 (interactive) |
| Failure reason | Unknown user name or bad password |
| Status | 0xC000006D (logon failure) |
| Substatus | 0xC000006A (incorrect password) |
| Caller process | ChatGPT.exe under WindowsApps (versioned package path omitted) |
| Source network address and port | Not populated |

The event was consistent with a local interactive authentication failure. An incorrect password could be caused by ordinary user error or another failed authentication attempt. The caller process field identifies the process requesting authentication; it does not prove malicious activity or establish the user's intent.

## 3. Correlation timeline

I filtered both 4624 and 4625 in a 20-minute window around the failed authentication. This returned 16 events. I inspected the nearest successful events before and after the failure and compared the target identities.

| Relative time | Event ID | New Logon / target | Evidence |
| --- | --- | --- | --- |
| T−14 seconds | 4624 | SYSTEM | services.exe; unrelated identity |
| T+0 | 4625 | ACCOUNT-A | Interactive type 2; incorrect password |
| T+4m 00s | 4624 | SYSTEM | Unrelated identity |
| T+4m 11s | 4624 | SYSTEM | services.exe; unrelated identity |
| T+4m 55s | 4624 | SYSTEM | services.exe; unrelated identity |
| T+9m 45s | 4624 | SYSTEM | services.exe; unrelated identity |

Although successful logons followed the failed login, their target identity was SYSTEM rather than ACCOUNT-A. The selected 4624 events therefore did not establish a successful retry for the affected user. Correlating events solely by timestamp would have produced a misleading conclusion.

## 4. SOC incident ticket

- **Trigger:** Isolated Windows failed interactive authentication.
- **Classification:** Low severity; no confirmed security incident.
- **Evidence:** One 4625 displayed in seven days; incorrect-password substatus; no source IP/port recorded; reviewed subsequent 4624 events target SYSTEM.
- **Conclusion:** No evidence of repeated failures or a successful same-account retry in the reviewed scope. This is not sufficient to label the event brute force or credential compromise.
- **Recommended action:** Confirm whether the authentication attempt was expected if the user can recall; continue monitoring for repeated failures, unexpected accounts, unusual logon types or sources, and escalate if corroborating suspicious activity appears. No containment action was justified by this isolated event.

## 5. Limitations and lessons learned

The review was limited to available Security logs on one endpoint, the specified time ranges and selected events. Missing network fields do not independently prove there was no remote activity. I did not verify the app's digital signature or investigate other telemetry. A benign classification remains preliminary pending any new evidence.

**Lesson:** A reliable analyst validates the target account, endpoint, logon type, source information, process, and timing before escalating. An authentication failure followed by a success is a hypothesis, not proof of compromise.

## References

- [Microsoft Learn: Event 4624 — successful logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft Learn: Event 4625 — failed logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
