# Rogue RDP: Threat Intelligence and Incident Triage

**Type:** Independent research and guided SOC simulation

**Background:** In October 2024, CERT-UA, AWS and Microsoft reported a real phishing campaign involving malicious RDP configuration files associated with Midnight Blizzard (APT29). The campaign demonstrated risks from unauthorized remote connections and potential exposure of local resources.

**Simulated evidence:**

- 10:00 — Suspicious impersonation email delivered.
- 10:03 — Endpoint telemetry records the Remote Desktop client opening the attachment.
- 10:04 — Firewall logs show an allowed connection to an unfamiliar external server.

**Assessment:** High-priority suspected security incident. The attachment activity and outbound connection are confirmed in the simulated data. The destination's malicious status, credential theft, resource exposure and persistence remain unconfirmed.

**Recommended response:** Preserve the message and relevant endpoint/network logs; escalate to incident response; contain the affected endpoint under approved procedures; investigate the destination and exposure; coordinate blocking, email remediation and credential protection based on findings.

**Lesson learned:** Threat intelligence provides context, but an analyst must correlate evidence and distinguish suspected compromise from confirmed impact.

**Primary sources:** [CERT-UA](https://cert.gov.ua/article/6281076) · [AWS](https://aws.amazon.com/blogs/security/amazon-identified-internet-domains-abused-by-apt29/) · [Microsoft](https://www.microsoft.com/en-us/security/blog/2024/10/29/midnight-blizzard-conducts-large-scale-spear-phishing-campaign-using-rdp-files/)

This is a guided learning exercise based on public threat intelligence, not an actual incident handled at work.
