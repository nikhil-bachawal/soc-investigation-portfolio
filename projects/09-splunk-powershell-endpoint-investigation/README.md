# Project 09 – Splunk Cloud SOC Lab: Suspicious Office PowerShell Investigation

**Date:** 31 December 2026  
**Type:** Guided hands-on personal endpoint investigation in Splunk Cloud  
**Disposition:** High-priority suspicious activity; malware execution and compromise unconfirmed

## Objective and scope

Investigate a simulated endpoint detection by correlating process creation, network and file events using SPL. The [synthetic Sysmon-style dataset](endpoint-lab.csv) contains 12 fictional records, including process creation (event 1), network connection (event 3), and file creation (event 11). No malware or encoded payload was executed; the command placeholder, identifiers, hosts, filenames and IP addresses are training data only.

## 1. Ingest and validate telemetry

I uploaded the CSV in Splunk Cloud using Add Data, selected CSV sourcetype, set the collection host to soc-endpoint-lab and used the default index. I confirmed 12 indexed events in Search & Reporting with All time selected. The dataset contains seven process creation, three network and two file creation events. The lab_host field represents the simulated original workstation, while the host field identifies the input.

## 2. Compare PowerShell process launches

```spl
source="endpoint-lab.csv" host="soc-endpoint-lab" event_id=1 image="powershell.exe"
| sort 0 _time
| table _time lab_host lab_user process_guid parent_image command_line
```

Observed three launches:

| Time (UTC) | Workstation | User | Process identifier | Parent | Command evidence |
| --- | --- | --- | --- | --- | --- |
| 10:30:07 | ws-finance | maya-lab | {EDU-002} | WINWORD.EXE | Encoded-command indicator, payload placeholder |
| 10:31:00 | ws-it | admin-lab | {EDU-004} | taskeng.exe | Encoded-command indicator, payload placeholder |
| 10:31:10 | ws-hr | sam-lab | {EDU-005} | explorer.exe | Get-Date |

The Office parent is more concerning than encoding alone. A scheduled administrative process might legitimately use encoded commands but still requires validation. Get-Date returns date/time and is not intrinsically suspicious.

## 3. Detection logic

I narrowed the detection to PowerShell launched by Word with the encoded-command flag, combining parent-process and command-line evidence rather than treating every PowerShell execution as malicious.

```spl
source="endpoint-lab.csv" host="soc-endpoint-lab" event_id=1 image="powershell.exe" parent_image="WINWORD.EXE"
| where like(lower(command_line),"%-encodedcommand%")
| table _time lab_host lab_user process_guid parent_image command_line
```

**Result:** one matching event, ws-finance / maya-lab / {EDU-002} at 10:30:07 UTC. Saved the detection as **SOC Lab - Suspicious Office PowerShell**. This is a manually run detection report, not a production or scheduled alert.

## 4. Correlate process, network and file activity

I used the process identifier and original host to correlate all activity belonging to the matching PowerShell process:

```spl
source="endpoint-lab.csv" host="soc-endpoint-lab" lab_host="ws-finance" process_guid="{EDU-002}"
| sort 0 _time
| table _time event_id image parent_image dest_ip dest_port target_filename
```

| Time (UTC) | Event ID | Evidence |
| --- | ---: | --- |
| 10:30:07 | 1 | Word launches PowerShell with encoded-command indicator |
| 10:30:15 | 3 | Same process connects to 198.51.100.24:443 |
| 10:30:24 | 11 | Same process creates %TEMP%/training-update.tmp |

The network connection occurred eight seconds after creation, and file creation nine seconds after the connection. Correlation by process identifier is more reliable than an IP-only match. This evidence does not establish a downloaded payload, malicious command execution, C2 communication or data theft.

## 5. Scope the destination IP

```spl
source="endpoint-lab.csv" host="soc-endpoint-lab" event_id=3 dest_ip="198.51.100.24"
| table _time lab_host lab_user process_guid image dest_ip dest_port
```

| Time (UTC) | Host | User | Process identifier | Image | Destination |
| --- | --- | --- | --- | --- | --- |
| 10:30:15 | ws-finance | maya-lab | {EDU-002} | powershell.exe | 198.51.100.24:443 |
| 10:30:33 | ws-finance | maya-lab | {EDU-003} | msedge.exe | 198.51.100.24:443 |

Two connections shared the destination on the same host, but only one belongs to the suspicious Word-to-PowerShell chain. Edge activity should be assessed independently; matching an IP alone does not establish maliciousness or a second compromised process.

## 6. SOC handover

**Assessment:** High-priority suspicious activity, not confirmed malware. The combination of an unusual Office-to-PowerShell parent chain, encoded-command indicator, network connection and temporary file creation warrants escalation and investigation. This is a synthetic exercise; there is no verified malicious payload, confirmed compromise, or exfiltration.

**Recommended next actions in a real environment:**

1. Review the Word document, full command line, process ancestry, EDR alerts, file hash and signer; preserve relevant evidence. Validate the user's activity and approved administrative scripts.
2. Review DNS, proxy and EDR network records to establish destination context and traffic; inspect subsequent file/process activity and scope across endpoints.
3. Contain the affected endpoint if unauthorized execution is established or incident-response policy warrants it. Evaluate affected accounts, persistence and data exposure; escalate to L2 with evidence and explicit unknowns.

No containment or external network activity was performed for this lab.

## 7. Limitations and lessons learned

- This is a small synthetic dataset with redacted placeholder command content, not a captured live malware sample. The external test IP is illustrative, not a real indicator of compromise.
- There are no script block, DNS, HTTP content, file hash, reputation or EDR records to prove maliciousness.
- The narrow Word/PowerShell detection is a starting point for a lab, not a comprehensive production detection. Legitimate automation can cause similar events; real detections require baselining, context and tuning.
- I practised Splunk Cloud ingestion, SPL filtering, parent-process detection, process identifier correlation, network and file pivots, scope analysis, and evidence-based incident response documentation.

## Reproduce the lab

Upload the CSV using the steps in section 1, use All time, and run the searches above. Expected results: 12 indexed records, three PowerShell process launches, one detection, three correlated timeline events, and two connections to the illustrative destination. This report describes a personal learning lab, not professional production SIEM experience.
