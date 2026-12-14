# Case 03 - European Central Bank Impersonation (Advance-Fee Fraud)

| Field | Value |
|---|---|
| Date analysed | 14 Dec 2026 |
| Sample | phishing_pot / sample-1669.eml (received 15 Nov 2022) |
| Category | Impersonation / advance-fee fraud (reply-based, no link or attachment) |
| Verdict | Malicious |
| Severity | Low (no payload; requires the victim to reply - financial loss only if they engage) |

## Summary
An email pretending to come from the European Central Bank (ECB) tells the recipient that a
"dormant fund" is waiting to be released. It contains no links or attachments - its only goal is
to get the victim to reply to a Gmail address, after which the scammer would request "release
fees" or personal documents. The From domain was spoofed: SPF soft-failed, DMARC failed and the
message was quarantined. The email was actually sent from a German company's mail server that
was most likely compromised.

## Header Analysis
- **From:** "Jean Patrick" <j.patrick@ecb[.]com> (spoofed; the real ECB uses ecb.europa.eu)
- **Reply-To:** jean.patrick.ecb@gmail[.]com - replies go to a free webmail account
- **To:** "Recipients" <j.patrick@ecb[.]com> - the sender's own address; real victims were in BCC (bulk mailing)
- **Message-ID:** ...@nhf-dc01-brk1[.]fvp-it[.]de - reveals the real sending system, not ecb.com
- **Received chain (bottom up):**
  1. Created on `nhf-dc01-brk1.fvp-it.de` via loopback (127.0.0.1) - generated on the server itself, likely by a script
  2. Internal host 10.6.8.73 -> `mail01.fvp-it.de`
  3. `mail01.fvp-it.de` (**195[.]250[.]48[.]102**) -> Microsoft 365 (recipient) - **originating public IP**
- ~19-minute delay between leaving mail01 (13:16 GMT) and reaching Microsoft (13:35) - consistent with a queued bulk send
- **SPF:** softfail - 195.250.48.102 is not authorised to send for ecb.com
- **DKIM:** none (not signed)
- **DMARC:** **fail**, action=quarantine
- **compauth:** **fail** (reason 000) - Microsoft confirms the sender identity is forged

![Headers](screenshots/case3-header.png)

## Domain Policy Check
- **MXToolbox DMARC lookup (ecb.com):** `v=DMARC1; p=quarantine; pct=100` - confirms why the
  message was quarantined
- DNS hosted at GoDaddy with reports sent to a third-party domain - ecb.com does not appear to
  belong to the European Central Bank

![DMARC](screenshots/case3-dmarc.png)

## Message Body Analysis
No URLs or attachments - designed to bypass link and attachment scanners. Social-engineering tactics:
- **Borrowed authority:** paragraphs copied from genuine ECB descriptions ("Single Supervisory
  Mechanism", "prudential supervision") to sound official
- **False prior contact:** "apologies for the delay in our response to you" implies the victim wrote first
- **Money hook:** a vague "pending fund in a dormant state" - no amount or details, to provoke a reply
- **Generic greeting:** "Good Day" - no name, sent in bulk
- **Third contact address:** signature lists jean.patrick.ecb@europe[.]com (free webmail), different
  from both the From and Reply-To addresses
- **Template leftovers:** stray "000" lines from a mass-mailing template
- **Expected next stage:** request for an "administration" or "transfer" fee and/or ID documents -
  classic advance-fee fraud

![Body](screenshots/case3-body.png)

## Sender IP Reputation
- **AbuseIPDB (195.250.48.102):** 0%, never reported
- NETHINKS GmbH (AS8319), Fulda, Germany - **Fixed Line ISP**, not a hosting provider
- Reverse DNS `mail01.fvp-it.de` matches the Received header - a properly configured business mail server
- Combined with the loopback origin, this points to a **compromised legitimate server or account**
  rather than attacker-rented infrastructure; the clean reputation is why it could deliver at all

![AbuseIPDB](screenshots/case3-abuseipdb.png)

## IOCs (defanged)
| Type | Value |
|---|---|
| Spoofed sender | j.patrick@ecb[.]com |
| Reply-To | jean.patrick.ecb@gmail[.]com |
| Contact in body | jean.patrick.ecb@europe[.]com |
| Sending server | mail01[.]fvp-it[.]de / nhf-dc01-brk1[.]fvp-it[.]de |
| IP | 195[.]250[.]48[.]102 |
| Subject | Final Fund Release Notice!!! |

## MITRE ATT&CK
- T1566 - Phishing (reply-based social engineering, no link or attachment)
- T1656 - Impersonation (posing as the European Central Bank)
- T1585.002 - Establish Accounts: Email Accounts (Gmail / europe.com reply addresses)
- T1584.004 - Compromise Infrastructure: Server (likely compromised fvp-it.de mail server)

## Recommended Actions
- Block the Reply-To and body contact addresses; quarantine further mail with this subject pattern
- Search mailboxes for the same subject / Reply-To and purge matching emails
- Check whether any user replied to the Gmail or europe.com address; if so, warn them not to pay
  any fees or send documents
- Notify the owner of fvp-it.de / NETHINKS abuse contact that their mail server appears to be sending spam
- Keep DMARC enforcement on at the gateway - it correctly quarantined this message
- User awareness: a Reply-To pointing to free webmail on an "official" email is a key warning sign

## Lessons Learned
- With no links or attachments, the headers and the wording are the only evidence - read both
- DMARC works when the attacker spoofs a domain they do not control (unlike Case 01's hacked account)
- The Message-ID and Received chain reveal the real sender even when the From line is forged
- A clean IP reputation can mean a compromised legitimate server, not a safe sender
