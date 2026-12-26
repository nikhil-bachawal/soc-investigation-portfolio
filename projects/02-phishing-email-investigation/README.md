# Project 02 — Phishing Email Investigation

**Date:** 26 December 2026  
**Scope:** Guided personal SOC lab and real Gmail email-header review. Not a professional incident response.

## Executive summary
I analysed a fictional credential-verification email, then inspected an actual unsolicited gift-themed email in Gmail's Spam folder using Show original. Both demonstrated why SPF PASS alone does not establish that a message is trustworthy.

**Disposition:** Suspected phishing or scam. Possible objective: obtaining credentials or personal information. No linked page was visited; no account compromise was established.

## 1. Simulated case — evidence and triage
The legitimate fictional company domain was company.example.

| Field | Training evidence |
|---|---|
| Displayed sender | IT Support, support@company-help.example |
| Reply-To | verify@account-check.example |
| Defanged URL | hxxps://account-check[.]example/verify |
| Social engineering | Threatened account suspension in 30 minutes |
| SPF / DKIM | PASS for account-check.example |
| DMARC | FAIL for company-help.example |

I identified the unusual sender, Reply-To and link domains. The deadline introduced urgency, and the authenticated domain did not align with the visible From domain. This supported a suspected credential-harvesting attempt, not confirmed compromise. All fields in this section were supplied for training.

## 2. Real email-header review — sanitized evidence
I opened an unsolicited gift-themed message in Gmail's Spam folder and selected **Show original**.

| Evidence | Observation |
|---|---|
| Subject | Unexpected offer of a free Christmas gift |
| SPF | PASS |
| DKIM | Not shown in the reviewed screenshot; unknown |
| DMARC | FAIL |
| Visible From domain | sender-a[.]example (anonymized) |
| Return-Path domain | Subdomain of mail-b[.]example (anonymized) |

The actual From and Return-Path organizational domains differed. I initially confused the receiving mail server with the sender and corrected that distinction. I searched for smtp.mailfrom= and header.from=; the latter could not be located with page search and the complete SMTP identity was not independently confirmed. I located Return-Path instead.

All actual addresses, unique subdomains, IPs, message identifiers and the original screenshot have been omitted. The placeholder domains are not the real sender domains.

## 3. Analysis
- SPF checks sending-host authorization for the SMTP identity. DKIM verifies a signing domain and signed-content integrity. DMARC requires an aligned successful SPF or DKIM identifier relative to the visible From domain.
- SPF PASS alongside DMARC FAIL is consistent with a possible alignment problem. The exact cause in the real message was not fully verified, and a different Return-Path can be legitimate.
- The unexpected gift offer adds suspicion. Credential or personal-data theft is a possible objective; the destination and actual intent were not verified.
- A DMARC failure does not establish phishing on its own. HTTPS likewise does not establish that a destination is trustworthy.

## 4. Recommended SOC response
1. Preserve the message and headers in authorized evidence storage.
2. Search mail-gateway telemetry for related messages using confirmed indicators.
3. Recommend narrowly scoped detection, quarantine, and blocks of verified malicious indicators through the approved change process.
4. Notify affected recipients not to interact with suspicious content, document findings and escalate to the SOC team.
5. Investigate any click or credential-submission evidence before deciding whether to reset passwords, revoke sessions or contain endpoints.

These are recommendations, not actions executed on live infrastructure or other users.

## 5. Conclusion and limitations
Both cases were classified as **suspected phishing**, with the actual email also potentially a scam. Neither credential submission nor account compromise was established. No URL reputation lookup, live landing-page visit, attachment execution or malware analysis was performed. The exercise reinforced safe initial triage, investigating authentication alignment, and separating suspected intent from verified impact.

## References
- [Gmail Help: Check if your Gmail message is authenticated](https://support.google.com/mail/answer/180707)
- [IETF RFC 9989: DMARC](https://datatracker.ietf.org/doc/html/rfc9989/)
