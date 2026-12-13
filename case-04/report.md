# Case 04 - Fake Package Delivery Notice (Shortened URL)

| Field | Value |
|---|---|
| Date analysed | 13 Dec 2026 |
| Sample | phishing_pot / sample-4805.eml (received 3 Jun 2024) |
| Category | Brand impersonation / delivery scam (phishing link) |
| Verdict | Malicious |
| Severity | Medium |

## Summary
A fake "package waiting for delivery" notice sent from a rented hosting server using a made-up
From domain. The email hides its destination behind a bit.ly short link, which was created about
9 hours before the email was sent and redirects to a domain flagged for phishing by 10 security
vendors. SPF "passed" only for the attacker's own server name; Microsoft's composite
authentication (compauth) failed.

## Header Analysis
- **From:** "⚠️EXPRESS DELIVERY" <support@tracking[.]expr[.]com>
- **Return-Path:** `<>` (empty / null sender - normally only used by automatic bounce messages)
- **Originating server:** yourhappy[.]bio (5[.]9[.]216[.]160) -> Microsoft 365 (recipient's provider)
- **Message-ID:** added by the recipient's own Microsoft server - the email arrived without one
- **SPF:** pass - but only for the HELO name `yourhappy.bio`, not for the From domain
- **DKIM:** none (message not signed)
- **DMARC:** none (`tracking.expr.com` has no DMARC policy)
- **compauth:** **fail** (reason 001) - Microsoft could not verify the sender's identity
- **Red flags:**
  - Three unrelated identities: display name ("EXPRESS DELIVERY"), From domain, and sending server
  - From domain belongs to no real courier
  - Empty Return-Path and missing Message-ID point to a bulk-mailing tool
  - Warning emoji in display name and the recipient's address in the subject to create urgency

![Headers](screenshots/case4-headers.png)

## URL Analysis
- **Short link:** hxxps://bit[.]ly/4bG5RTW
- **Expanded (via bit.ly `+` preview, without visiting):** hxxps://utilekoala[.]com/0/0/0/529b9a11f169148d612dad3a3e72cb7e
- Short link created **3 Jun 2024 11:07 UTC**; email sent **19:49 UTC** the same day - built for this campaign
- Destination domain is unrelated to any courier; the 32-character hex path looks like a campaign/tracking ID,
  typical of a redirector that forwards victims to the final phishing page
- **VirusTotal (destination):** 10/93 - Phishing (Kaspersky, Sophos, BitDefender, Fortinet, Forcepoint,
  G-Data, alphaMountain, CyRadar, Lionic), Malicious (Webroot); still flagged on 13 Dec 2026
- **VirusTotal (bit.ly link):** 1 Phishing (Gridinsoft), 1 Suspicious (AILabs) - low because scanners
  mostly judge the legitimate bit.ly domain; shorteners hide the real destination from security tools
- **URLScan (utilekoala.com):** hostname first seen ~2023, last seen ~2024; never scanned before -
  the domain was reused across campaigns
- **URLScan (bit.ly link, private scan):** Bitly now serves an interstitial page showing the destination
  with a "Continue to link destination" button instead of redirecting automatically, indicating the
  link has been restricted
- **Final landing page:** could not be observed - the redirect chain is no longer active

![Bitly preview](screenshots/case4-bitly-preview.png)
![VirusTotal](screenshots/case4-virustotal.png)
![URLScan history](screenshots/case4-urlscan.png)
![URLScan scan](screenshots/case4-urlscan-scan.png)

## Sender IP Reputation
- **AbuseIPDB (5.9.216.160):** 0% abuse confidence, 1 report (~2 years ago, matching the campaign period)
- Hetzner Online GmbH (AS24940), Falkenstein, Germany - Data Center/Web Hosting
- Reverse DNS is Hetzner's default `static.160.216.9.5.clients.your-server.de`, which does not match
  the HELO name `yourhappy.bio` - legitimate mail servers set matching reverse DNS
- A low score does not clear the IP: attackers often use freshly rented servers with no history

![AbuseIPDB](screenshots/case4-abuseipdb.png)

## IOCs (defanged)
| Type | Value |
|---|---|
| Sender | support@tracking[.]expr[.]com |
| Sending server (HELO) | yourhappy[.]bio |
| IP | 5[.]9[.]216[.]160 |
| Short URL | hxxps://bit[.]ly/4bG5RTW |
| Destination domain | utilekoala[.]com |
| Destination URL | hxxps://utilekoala[.]com/0/0/0/529b9a11f169148d612dad3a3e72cb7e |

## MITRE ATT&CK
- T1566.002 - Phishing: Spearphishing Link
- T1204.001 - User Execution: Malicious Link
- T1583.001 - Acquire Infrastructure: Domains

## Recommended Actions
- Block utilekoala[.]com, tracking[.]expr[.]com, yourhappy[.]bio and 5[.]9[.]216[.]160 at the email gateway and web proxy
- Search mailboxes for the same subject pattern / sender and purge matching emails
- Check proxy logs for clicks on the bit.ly link or utilekoala[.]com; if any user entered card or
  login details, reset credentials and alert the user to contact their bank
- Report the short link to Bitly's abuse team
- Consider a mail-flow rule to quarantine messages with compauth=fail and an empty Return-Path

## Lessons Learned
- SPF can "pass" for the attacker's own server - check which domain it passed for, and rely on DMARC/compauth
- URL shorteners hide destinations from scanners; always expand (bit.ly `+` trick) and scan the real target
- A clean IP reputation score is not evidence of a clean email
