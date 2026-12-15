# Phishing Analysis Case Studies

Five SOC L1-style phishing investigations, each written up as an incident ticket: header analysis,
URL and attachment analysis, threat intelligence, IOCs, MITRE ATT&CK mapping and recommended actions.

The set covers four different attack techniques **and one false positive**. Real triage work means
confirming when a reported email is safe as well as catching the malicious ones.

---

## Case Summary

| # | Case | Technique | Verdict | Severity | Key finding |
|---|---|---|---|---|---|
| 01 | [Mailbox Quota Credential Phishing](case-01/report.md) | Fake webmail login sent from a compromised government account | Malicious | Medium | **SPF, DKIM and DMARC all passed** - authentication proves the sending server, not the sender's intent |
| 02 | [Malicious ISO Attachment](case-02/report.md) | Fake invoice carrying an ISO with packed Andromeda malware | Malicious | High | Malware analysed **without running it** (hashes + existing sandbox reports); ISO used to bypass Mark-of-the-Web |
| 03 | [European Central Bank Impersonation](case-03/report.md) | Advance-fee fraud - no links or attachments, Gmail Reply-To | Malicious | Low | Spoofed domain caught by **DMARC fail**; Message-ID revealed a compromised German mail server |
| 04 | [Fake Delivery Notice (bit.ly)](case-04/report.md) | Courier impersonation with the link hidden behind a URL shortener | Malicious | Medium | SPF "passed" for the attacker's own server - **compauth failed**; destination flagged by 10 vendors |
| 05 | [Genuine Delivery Notice - False Positive](case-05/report.md) | Legitimate shipping email reported by a user | **Benign** | None | DKIM signed by the real sender; apparent red flags explained by Amazon SES infrastructure |

---

## Skills Demonstrated

- **Email header analysis** - reading the `Received` chain to find the originating IP, interpreting
  SPF / DKIM / DMARC / compauth results, spotting Return-Path, Reply-To and Message-ID anomalies
- **URL analysis** - expanding shortened links without visiting them, checking redirect chains,
  domain age and reputation, stripping victim identifiers before scanning
- **Safe malware handling** - extracting and hashing attachments in an isolated VM, hashing files
  inside containers, using threat intelligence instead of detonation
- **Threat intelligence** - VirusTotal, URLScan, AbuseIPDB, WHOIS, MXToolbox; separating real IOCs
  from benign noise (e.g. certificate OCSP checks); weighing conflicting malware family labels
- **Incident documentation** - verdicts, severity, defanged IOCs, MITRE ATT&CK mapping and
  actionable recommendations in a consistent ticket format
- **Judgement** - recognising when an apparent red flag is normal, and closing a false positive with evidence

---

## Methodology

Each case follows the same triage workflow:

1. **Headers** - sender identity (From / Return-Path / Reply-To), `Received` chain read bottom-up
   to find the origin, authentication results, Message-ID
2. **Sender reputation** - originating IP (AbuseIPDB), domain age and registration (WHOIS), DMARC policy (MXToolbox)
3. **URLs** - extracted from the decoded body without clicking, shorteners expanded safely,
   destinations checked on URLScan (private scans) and VirusTotal
4. **Attachments** - saved and hashed inside the VM only, container contents listed, hashes searched on VirusTotal
5. **Body** - social-engineering tactics: authority, urgency, money hooks, false prior contact
6. **Verdict and ticket** - verdict, severity, defanged IOCs, MITRE ATT&CK techniques, recommended actions, lessons learned

---

## Lab Setup and Safety

- **Analysis VM:** Kali Linux in VirtualBox on a Windows host
- **Isolation:** NAT networking, shared folders off, drag-and-drop off, shared clipboard off
  (host-to-guest only when pasting commands)
- **Snapshots:** a clean snapshot restored after every case
- **Malware rules:** Windows samples only handled on Linux, never executed, never copied to the host,
  never uploaded - analysed by hash only
- **Evidence:** screenshots and reports kept on the host, outside the VM
- **Privacy:** personal details redacted; personalised links not submitted to public scanners

---

## Tools

| Purpose | Tools |
|---|---|
| Header and body parsing | Python `email` module, `grep` |
| File analysis | `file`, `md5sum`, `sha256sum`, `7z` |
| URL / domain intelligence | URLScan.io, VirusTotal, WHOIS, Bitly link preview |
| IP reputation | AbuseIPDB |
| DNS / email policy | MXToolbox (DMARC lookup), Gmail "Show original" |
| Framework | MITRE ATT&CK |

---

## Repository Structure

```
phishing-analysis-case-studies/
├── README.md
├── case-01/  report.md + screenshots/
├── case-02/  report.md + screenshots/
├── case-03/  report.md + screenshots/
├── case-04/  report.md + screenshots/
└── case-05/  report.md + screenshots/
```

---

## Sources and Disclaimer

- Malicious samples (Cases 01-04) come from the public
  [phishing_pot](https://github.com/rf-peixoto/phishing_pot) collection of real phishing emails.
  Case 05 is a genuine email from my own inbox, with personal details redacted.
- **No sample files are stored in this repository.** All IOCs are defanged
  (`hxxp://`, `example[.]com`). Do not visit them.
- Reputation scores reflect the date of analysis (December 2026); infrastructure from older campaigns
  may have changed hands since.
- For educational and portfolio purposes only.
