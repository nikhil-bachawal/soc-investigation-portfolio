# Project 08 – Splunk Cloud SOC Lab: Suspicious Authentication Investigation

**Date:** 31 December 2026  
**Type:** Hands-on personal SOC lab using synthetic Windows-style authentication records  
**Platform:** Splunk Cloud Platform (trial), Search & Reporting  
**Disposition:** Suspicious authentication / suspected brute force, medium severity; compromise unconfirmed

## Objective

Practice a SOC analyst workflow from data ingestion and validation through detection, alert triage, event correlation, scope analysis, and incident handover. The dataset contains fictional users, hosts and IP addresses; no production systems, client logs, or real credentials are involved.

## 1. Data ingestion and validation

I uploaded [auth-lab.csv](auth-lab.csv) via Splunk's Add Data wizard, used the CSV source type, verified timestamp and field parsing in the preview, set the collection host to soc-auth-lab, and used the default index. The original simulated endpoint name is stored in lab_host. I selected **All time** in Search & Reporting because the synthetic events are dated 30 December 2026.

Splunk returned 11 events. To establish the baseline, I ran:

```spl
source="auth-lab.csv" host="soc-auth-lab"
| stats count AS events BY event_id
```

| Windows event ID | Meaning | Observed count |
| --- | --- | ---: |
| 4624 | Successful logon | 5 |
| 4625 | Failed logon | 6 |

## 2. Detection logic

I investigated repeated failed network logons (logon type 3). The search groups failures for the same user, endpoint and source IP into five-minute fixed windows and returns groups with five or more failures.

```spl
source="auth-lab.csv" host="soc-auth-lab" event_id=4625 logon_type=3
| bin _time span=5m
| stats count AS failures BY _time lab_user lab_host src_ip
| where failures>=5
```

**Observed result:** one matching group.

| Window start (UTC) | User | Endpoint | Source IP | Failures |
| --- | --- | --- | --- | ---: |
| 2026-12-30 10:00:00 | alex-lab | ws-a | 192.0.2.10 | 5 |

I saved the detection as the Splunk report **SOC Lab - Repeated Failed Network Logons**. This is a manually run detection search, not a configured continuously scheduled alert.

## 3. Investigate the matching activity

I pivoted into all authentication records sharing the exact user, host and source IP:

```spl
source="auth-lab.csv" host="soc-auth-lab" lab_user="alex-lab" lab_host="ws-a" src_ip="192.0.2.10"
| sort 0 _time
| table _time event_id lab_user lab_host src_ip logon_type
```

| Time (UTC) | Event ID | Observation |
| --- | --- | --- |
| 10:00:10 | 4625 | Failed network logon |
| 10:00:35 | 4625 | Failed network logon |
| 10:01:05 | 4625 | Failed network logon |
| 10:01:30 | 4625 | Failed network logon |
| 10:02:05 | 4625 | Failed network logon |
| 10:02:45 | 4624 | Successful network logon |

All six records matched alex-lab, ws-a, 192.0.2.10 and logon type 3. The successful logon occurred 40 seconds after the last failure and 2 minutes 35 seconds after the first. I saved this as a second report, **SOC Lab - Authentication Incident Timeline**.

### Check alternative successful logons

```spl
source="auth-lab.csv" host="soc-auth-lab" event_id=4624
| sort 0 _time
| table _time lab_user lab_host src_ip logon_type
```

The same user from a different source (192.0.2.20), the same user on ws-b, and other users do not match all three indicators. Only the 10:02:45 success matches the repeated failures' exact user, host and source IP.

## 4. Scope the investigation

```spl
source="auth-lab.csv" host="soc-auth-lab" src_ip="192.0.2.10"
| stats count AS events BY lab_user lab_host event_id
```

| User | Endpoint | Event ID | Count |
| --- | --- | ---: | ---: |
| alex-lab | ws-a | 4624 | 1 |
| alex-lab | ws-a | 4625 | 5 |
| alex-lab | ws-b | 4624 | 1 |
| robin-lab | ws-a | 4624 | 1 |

The source appears in eight events: five failures and three successful logons. Only the alex-lab/ws-a combination shows repeated failures. Other successful logons alone do not establish lateral movement or wider compromise.

## 5. Incident handover

**Finding:** Medium severity suspicious authentication, consistent with possible brute-force activity. Repeated failed network logons followed by a matching success merit investigation, but could also reflect a legitimate user's mistyped password. Account compromise is not confirmed.

**Recommended next actions:**

1. Verify whether the user initiated the authentication attempts.
2. Establish source ownership and expected device/network context; inspect failure reason/status and authentication method in original security logs.
3. Review endpoint and identity telemetry after the successful logon for unauthorized access, unusual process execution, privilege changes, or other activity.
4. Hunt for additional affected accounts and endpoints. Escalate promptly if unauthorized access is corroborated; follow the organization's containment procedure.

No containment action was performed because this is a synthetic training dataset.

## 6. Limitations and lessons learned

- Eleven synthetic records do not represent a production environment; there is no endpoint, MFA, failure-status or user-confirmation evidence. There is no confirmed malicious source, compromised account, or lateral movement.
- A five-minute fixed bucket can split activity across adjacent windows. The threshold is illustrative; production rules require baselining and tuning.
- A successful logon after failures is a useful signal, not proof of malicious activity. Correlate by user, host, IP, logon type, time and other supporting evidence.
- This exercise demonstrates actual hands-on work in Splunk Cloud, including ingestion, SPL, saved reports, detection and evidence-based triage. It is not professional production SIEM experience.

## Reproduce the lab

Import the synthetic CSV using the steps in section 1, select All time, and run the searches above. If you choose a different collection host, update the searches to use it. Expected observed counts: 11 events, 5 successes, 6 failures, one detection group of 5 failures, six matching timeline events and eight source-scope events.
