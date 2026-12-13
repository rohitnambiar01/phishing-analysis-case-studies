# Case 01 - Mailbox Quota Credential Phishing

| Field | Value |
|---|---|
| Date analysed | 13 Dec 2026 |
| Sample | phishing_pot / sample-2014.eml (received 13 Jun 2023) |
| Category | Credential phishing |
| Verdict | Malicious |
| Severity | Medium |

## Summary
A fake "mailbox quota exceeded" warning sent from a legitimate but likely compromised
Indonesian government mail server. The email links to a fake webmail page that pre-fills
the victim's email address to harvest their password. All email authentication checks
(SPF, DKIM, DMARC) passed, showing that authentication alone cannot confirm an email is safe.

## Header Analysis
- **From:** "Quota Warning" <admin@dpu[.]bandung[.]go[.]id>
- **Return-Path:** matches From; no Reply-To; Message-ID domain matches sender
- **Originating IP:** 184[.]75[.]223[.]219 (HELO presented as bare IP 178[.]162[.]212[.]214 - mismatch)
- **Relay:** ns1[.]bandung[.]go[.]id (103[.]108[.]201[.]201) -> Proton Mail
- **SPF / DKIM / DMARC:** pass / pass / pass
- **Red flags:**
  - Sender (a regional public works department) has no relationship to the recipient's mail provider
  - Generic display name "Quota Warning"; recipient's address used in the subject line
  - External IP relaying through a government mail server suggests a compromised account
  - Message body is Base64-encoded, a common technique to evade content filters

![Headers](screenshots/01-headers.png)

## URL Analysis
- **URL:** hxxps://mail[.]costom[.]best/international.html?look=<victim-email>
- Link domain is unrelated to the sender; the `mail.` subdomain imitates a webmail portal; low-cost `.best` TLD
- The `?look=` parameter pre-fills the victim's email on the fake login page and identifies who clicked
- Victim email was removed from the URL before scanning to avoid leaking it or alerting the attacker
- **VirusTotal:** 12/92 detections, mostly "Phishing" (Kaspersky, ESET, BitDefender, Sophos, Fortinet)
- **URLScan:** hostname first seen ~2023, last seen ~2024; private scan on 13 Dec 2026 failed with a
  DNS error (domain no longer resolves - site taken down)
- **WHOIS (costom.best):** No current registration record - domain has expired/been dropped,
  consistent with the DNS resolution failure
- **AbuseIPDB (184.75.223.219):** 1,687 reports from 258 reporters, abuse confidence 49%
  (Elevated); hosting/data-center IP (Amanah Tech Inc., AS32489, Toronto, Canada).
  A hosting IP connecting to a government mail server supports the compromised-account theory.
  (Reputation data current as of Dec 2026; the email dates from Jun 2023.)

![VirusTotal](screenshots/case1-virustotal.png)
![URLScan history](screenshots/case1-urlscan.png)
![URLScan DNS error](screenshots/case1-urlscanprivate.png)
![AbuseIPDB](screenshots/case1-abuseipdb.png)
![WHOIS](screenshots/case1-whois.png)

## IOCs (defanged)
| Type | Value |
|---|---|
| Sender | admin@dpu[.]bandung[.]go[.]id |
| Domain | mail[.]costom[.]best |
| URL | hxxps://mail[.]costom[.]best/international.html |
| IP (origin) | 184[.]75[.]223[.]219 |
| IP (relay) | 103[.]108[.]201[.]201 |

## MITRE ATT&CK
- T1566.002 - Phishing: Spearphishing Link
- T1586.002 - Compromise Accounts: Email Accounts
- T1056.003 - Input Capture: Web Portal Capture

## Recommended Actions
- Block the domain costom[.]best and the origin IP at the email gateway and web proxy
- Search mailboxes for the same subject/sender and purge matching emails
- Check proxy logs for users who visited the URL; force a password reset and review sign-in logs for them
- Notify the sender organisation (bandung.go.id) that their mail account appears compromised
- Use as a user-awareness example: authentication "pass" does not mean an email is safe

## Lessons Learned
- SPF/DKIM/DMARC prove which server sent an email, not whether the sender is trustworthy
- "No verdict" on a scanner means no data, not a clean result
- Strip victim identifiers from URLs before submitting them to public scanners
