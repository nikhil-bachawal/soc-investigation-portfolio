# SOC Incident Analysis: Mistral AI Vibe Sandbox Breach

**Type:** Desk-based SOC analysis of public reporting (not an employer incident)
**Analyst:** Nikhil Kumar Bachawal — Junior SOC Analyst portfolio project
**Report date:** 29 December 2026
**Primary source:** The Hacker News, 28 Dec 2026 — "Intruder Breached Mistral AI's Vibe Sandboxes, Exposure of Customer Code and Secrets Unresolved"
https://thehackernews.com/2026/12/intruder-breached-mistral-ais-vibe.html

## Executive summary

An unidentified intruder accessed a limited number of Mistral AI Vibe sandboxes in early November 2026. The sandboxes are temporary cloud workspaces where the Vibe assistant runs coding and office tasks; affected sandboxes were created on 3–4 November 2026 and active during the attack. Depending on the task, a sandbox may have contained customer source code cloned from GitHub, uploaded files, and session content/history.

Mistral said it contained the access within hours, revoked stolen "system credentials" and shut down affected sandboxes. However, it also told customers it cannot confirm precisely what data was present in each sandbox or what was actually copied, and advised revoking/replacing any credentials or secrets that may have been stored in an affected sandbox.

The SOC lesson is about evidence limits: code already cloned into a sandbox can be read without generating new GitHub log entries, and GitHub Git-event audit logs are retained for only seven days — so by the time customers were emailed weeks later, the most direct records were already gone.

## Verdict: true positive (exposure unresolved)

**Classification:** True positive — confirmed unauthorized access; data exposure unconfirmed
**Confidence:** High that unauthorized access occurred; low on exactly what was taken
**Severity for an affected customer:** High, driven by secret/code exposure uncertainty

Why this is not a false positive:

- The vendor confirmed unauthorized access to customer sandboxes and notified affected customers directly.
- Containment actions were taken: access contained within hours, credentials revoked, affected sandboxes shut down.
- An independent investigation with relevant authorities was reported.

Why it is also not a confirmed data-theft verdict:

- The vendor explicitly cannot confirm what was in each sandbox or what was copied.
- No public evidence shows a stolen token being used or a repository being changed.
- Clean GitHub logs cannot prove the cloned working copy was not read, because reading local sandbox files creates no GitHub event.

Benign explanations considered:

| Hypothesis | Assessment |
|---|---|
| Normal sandbox isolation test / internal access | Ruled out — vendor describes an intruder, stolen credentials and customer notification. |
| No logs of misuse means no exposure | Rejected — absence of evidence here is a logging/retention limit, not proof of safety. |
| Shutting down sandboxes ends the risk | Rejected — secrets stored in a sandbox remain valid at their issuing service until revoked there. |

Analyst judgment: treat as a true-positive incident with assumed secret exposure for affected sandboxes. The correct SOC posture is "rotate first, then hunt", not "wait for proof of misuse".

## Timeline

| Date | Event |
|---|---|
| 3–4 Nov 2026 | Affected sandboxes created and active; intruder accesses a limited number of them in early November. |
| Within hours (per vendor) | Access contained, stolen system credentials revoked, affected sandboxes shut down. |
| Mid-Nov 2026 | GitHub Git-event audit logs for 3–4 Nov expire (7-day retention). |
| Week before 28 Dec 2026 | Mistral emails affected customers; advises secret rotation and account review. |
| 28 Dec 2026 | Public reporting; no public advisory on vendor security/trust pages as of that date. |

Unknowns: discovery date, initial access method, number of affected customers, whether any customer secret or GitHub token was reachable, and whether anything was copied. Record as unknowns.

## Attack surface analysis

- Each Vibe session runs in an isolated sandbox, deleted at session end, with no access to the user's own computer (per vendor documentation).
- For coding tasks, the sandbox holds a GitHub token able to clone selected repositories, read files, push commits and open pull requests in the user's name. Token reach is capped at the narrower of the user's repository permissions and the Mistral GitHub App grants, and cannot bypass branch protections.
- Therefore the realistic worst case for an affected customer is: source code read, uploaded files/session history read, and any secret present in the sandbox reused elsewhere until revoked.

### MITRE ATT&CK mapping (analyst inference from public reporting)

- Valid Accounts: Cloud Accounts (T1078.004) — stolen system credentials reported
- Steal Application Access Token (T1528) — GitHub/API tokens potentially present in sandboxes
- Data from Cloud Storage (T1530) — sandbox files, cloned code, session history
- Unsecured Credentials (T1552) — secrets stored in task workspaces as the exposure path

Initial access technique is not publicly disclosed; do not speculate beyond this.

## Impact assessment for a customer SOC

- **Code confidentiality:** Private repository contents cloned into an affected sandbox may have been read.
- **Secret exposure:** API keys, cloud credentials or tokens placed in tasks/files must be assumed exposed.
- **Supply-chain risk:** If a GitHub token was reachable, unauthorized commits/PRs are theoretically possible within token scope; branch protection limits direct pushes to protected branches, so review PRs and unprotected branches.
- **Evidence risk:** Short log retention destroys the ability to scope precisely after delayed notification.

## Incident handling playbook (customer side)

### Triage
1. Identify whether anyone in the organization ran Vibe tasks in sandboxes created 3–4 Nov 2026; collect task list, repositories touched, uploaded files and connected services.
2. Classify as true positive with assumed secret exposure; open a high-severity incident even without proof of misuse.
3. Preserve remaining logs immediately: GitHub organization audit events (non-Git events retained 180 days in UI, up to 7 months via API), personal security logs (90 days), identity provider logs, cloud/API key usage logs, and any log exports/streaming archives that may still hold November Git events.

### Containment
1. Revoke and replace, at the issuing service, every credential/secret an affected task could have used or stored — GitHub tokens, cloud keys, API keys, database passwords.
2. Review the Mistral GitHub App's access; remove repository grants and authorizations no longer needed.
3. Force re-authentication / session revocation for accounts that used affected sandboxes where the identity provider supports it.

### Eradication and hunt
1. Review GitHub activity after 4 Nov 2026: new PRs, commits to unprotected branches, new deploy keys, new OAuth/GitHub App authorizations, repository permission changes.
2. Hunt cloud and SaaS logs for use of rotated secrets from unusual IPs, regions or user agents after 3 Nov 2026.
3. Search code and CI logs for secrets that were present in affected tasks; rotate anything found, even if already rotated once, if the old value appears in logs.
4. Check whether exposed code contains credentials, internal URLs, or customer data that expands notification duties.

### Recovery
1. Re-issue least-privilege tokens: short-lived, repository-scoped, read-only where the task allows.
2. Add secret-scanning and push protection on repositories used with AI coding assistants.
3. Set a policy for AI assistants: no production secrets in prompts/uploads, sandbox tasks use test credentials, and log streaming/retention must exceed vendor notification delays.

### Lessons learned
- AI coding sandboxes are part of the software supply chain and must be in the asset/identity inventory, with token scope reviewed like any CI system.
- Log retention is an incident-response control: 7-day Git-event retention is shorter than real vendor disclosure timelines. Stream audit logs to long-term storage.
- "Isolated and deleted at session end" does not equal "safe if accessed during the session". Data present during the window is the exposure.
- Vendor transparency gaps (no public advisory, unnamed investigation authorities, unclear discovery date) should be recorded as supplier-risk findings.

## Detection opportunities

- GitHub audit log alerts: GitHub App authorization changes, deploy key creation, repository permission changes, PRs opened by app/bot identities outside working hours
- Secret usage anomalies: API keys used from new ASN/region shortly after creation or after long dormancy
- Impossible-travel and token-reuse signals in identity provider logs
- Egress/volume anomalies from AI assistant integrations, where vendor telemetry is available to enterprise customers

Example hunt logic (vendor-neutral pseudocode):

```text
github_audit_logs
| where timestamp >= "2026-11-03"
| where action in ("oauth_authorization.create", "deploy_key.create",
                   "repository_permission.change", "pull_request.open")
| summarize count() by actor, action, repo
```

```text
api_key_usage_logs
| where key_id in (rotated_keys_from_affected_tasks)
| where timestamp >= "2026-11-03"
| where source_asn not in (known_corporate_asns)
```

False-positive tuning: developers legitimately open PRs, rotate keys and authorize apps during normal work, and AI assistants generate bot-attributed activity by design. Baseline the Mistral GitHub App's normal actor, repositories and hours first; alert on scope expansion (new repos, new permissions, new keys) rather than on every app action. During the incident, temporarily lower thresholds for the affected accounts only, with an expiry date on the tuning exception.

## Indicators

No IP addresses, hashes, domains or account identifiers were published in the source article. I have not invented any. Affected customers should request indicators and per-sandbox details directly from Mistral.

## Skills demonstrated

True-positive classification under uncertainty, evidence/retention analysis, token and supply-chain risk assessment, secret-rotation planning, hunt design across GitHub/identity/cloud logs, and false-positive tuning for AI-assistant activity.
