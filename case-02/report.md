# Case 02 - Malicious ISO Attachment (Fake Invoice Delivering Andromeda Malware)

| Field | Value |
|---|---|
| Date analysed | 14 Dec 2026 |
| Sample | phishing_pot / sample-2571.eml (received 14 Jan 2020) |
| Category | Malware delivery (malicious attachment) |
| Verdict | Malicious |
| Severity | High (opening the attachment runs a backdoor/downloader) |

## Summary
A fake "due invoice / wire transfer" email with a spoofed Italian sender carries an ISO disk
image named `quotation.iso`. The ISO contains a single packed Windows executable detected by
61/72 vendors, most commonly as the **Andromeda (Gamarue)** backdoor/downloader. ISO files are
used to slip past email filters and to avoid Windows' Mark-of-the-Web warning. In sandboxes the
malware contacts a C2 server and downloads a next stage from OneDrive. The malware was packaged
the same morning the email was sent.

**Safety note:** the attachment was analysed only inside an isolated Linux VM using hashes and file
listings. Nothing was executed, and the file never left the VM - VirusTotal was searched by hash
only and its existing sandbox reports were used instead of detonating the sample.

## Header Analysis
- **From:** Paolo Reggiani <Paol.Reggiani@moss[.]it> (display name and address don't match - "Paol")
- **Return-Path:** matches From; no Reply-To
- **Originating IP:** 213[.]227[.]154[.]65 - single hop, sent as `moss.it` but the IP has **no reverse DNS** ("unknown")
- **SPF:** fail - IP not authorised to send for moss.it
- **DKIM:** none
- **DMARC:** none (moss.it policy p=none, so the SPF failure was not enforced and the email was delivered)
- **Subject:** "FW: Due Invoice Payment - protonmail.com - Wire Transfer Document"
- **Red flags:**
  - Fake "FW:" to look like an existing conversation; victim's own domain inserted into the subject
  - Financial urgency ("Due", "Invoice", "Wire Transfer")
  - Subject says invoice / wire transfer, attachment is called "quotation"
  - US Pacific timezone (-0800) in the Date header for a supposedly Italian sender
  - A business would never send an invoice as an ISO disk image

![Headers and attachment](screenshots/case2-header.png)

## Attachment Analysis
| Item | Value |
|---|---|
| Attachment | quotation.iso (114,688 bytes, ISO 9660 image) |
| ISO MD5 | 6aef1d7f88e8aa450a0c604b4caee5ba |
| ISO SHA256 | 75fdb848eac332b4ca7d88f497e7ba7ebbb9a798d825b28cf1f87b9d7149e87f |
| File inside | makave (2)_protected_68A4BB0.exe (53,248 bytes) |
| EXE MD5 | d6e2c068e30e1c6bc6aa27368930c12c |
| EXE SHA256 | f74d3364ef9d3e3df4173a7f12d48348af44bf150c0ffcd01f0054e86ebb7e0e |

- Contents listed with `7z l` and the inner file hashed with `7z e -so | sha256sum` - never extracted or run
- "protected" in the filename suggests the payload is wrapped in a crypter/packer
- **Timeline (14 Jan 2020, UTC):** EXE created 00:56 -> packed into ISO 02:08 -> email sent 08:06,
  so the payload was built for this campaign
- Analyst note: a first hashing attempt returned `d41d8cd9...` / `e3b0c442...`, the well-known hashes
  of an **empty file** - the filename pattern was case-sensitive and matched nothing; corrected and re-run

![Hashes](screenshots/case2-hashes.png)
![EXE hashes](screenshots/case2-exe-hashes.png)

## Threat Intelligence (VirusTotal, hash search only)
**EXE - 61/72 malicious**
- Popular threat label: `trojan.androm/ejzz` - family labels **androm**, ejzz, fareitvb
- Threat categories: trojan, dropper
- Sandbox verdicts: Dr.Web vxCube - MALWARE; Lastline - MALWARE TROJAN; VMRay - SPREADER
- Vendor names include `Trojan/Win32.VBInject` (AhnLab) and `Backdoor:Win32/Injector` (Alibaba),
  indicating a Visual Basic injector/packer around the payload
- Also seen on VirusTotal under the name `TRAPFALL.exe` - attackers rename files, so the hash is the reliable IOC

**ISO - 38/57 malicious**
- Behaviour tags: contains-pe, long-sleeps, detect-debug-environment, checks-disk-space,
  checks-user-input, calls-wmi - **anti-sandbox / anti-analysis checks**
- Sigma rule match: **Suspicious Mount-DiskImage** - disk images abused to deliver payloads without Mark-of-the-Web
- YARA rule match: `LokiBot_Dropper_Packed_R11_Feb18` - a different family name than the EXE result.
  Many families share the same commercial packers and YARA rules often match the packer layer, so
  **Andromeda is assessed as the most likely family** (vendor majority and sandbox agreement),
  with the LokiBot match noted as a shared-packer indicator

**Sandbox behaviour summary:** 3 HTTP requests, 5 DNS lookups, 5 IP connections, 15 dropped files,
1 high-severity MITRE signature

![VirusTotal EXE](screenshots/case2-vt-exe.png)
![VirusTotal ISO](screenshots/case2-vt-iso.png)
![VirusTotal behaviour](screenshots/case2-vt-behavior.png)

## Network Indicators (from VirusTotal Relations)
| Indicator | Assessment |
|---|---|
| hxxp://solouro[.]cf/makave/sab.php | **Malicious - C2 / payload server.** Contacted 16 Jan 2020; the `makave` path matches the EXE name |
| hxxps://onedrive[.]live[.]com/download?cid=674027E0093531EF&resid=674027E0093531EF!115 | **Abuse of a legitimate service** - next-stage download hosted on OneDrive (5/92). Report the link; do not block OneDrive itself |
| fgtngw.by.files.1drv.com | OneDrive file-storage host serving the download above |
| ocsp.digicert.com, digicert.com, live.com | **Benign noise** - Windows certificate (OCSP) checks; not IOCs |

![VirusTotal relations](screenshots/case2-vt-relations.png)

## IOCs (defanged)
| Type | Value |
|---|---|
| Sender | Paol.Reggiani@moss[.]it |
| Sender IP | 213[.]227[.]154[.]65 |
| Attachment name | quotation.iso |
| ISO SHA256 | 75fdb848eac332b4ca7d88f497e7ba7ebbb9a798d825b28cf1f87b9d7149e87f |
| ISO MD5 | 6aef1d7f88e8aa450a0c604b4caee5ba |
| EXE SHA256 | f74d3364ef9d3e3df4173a7f12d48348af44bf150c0ffcd01f0054e86ebb7e0e |
| EXE MD5 | d6e2c068e30e1c6bc6aa27368930c12c |
| C2 domain | solouro[.]cf |
| C2 URL | hxxp://solouro[.]cf/makave/sab.php |
| Payload URL | hxxps://onedrive[.]live[.]com/download?cid=674027E0093531EF&resid=674027E0093531EF!115 |

## MITRE ATT&CK
- T1566.001 - Phishing: Spearphishing Attachment
- T1204.002 - User Execution: Malicious File
- T1553.005 - Subvert Trust Controls: Mark-of-the-Web Bypass (ISO container)
- T1027.002 - Obfuscated Files or Information: Software Packing
- T1497 - Virtualization/Sandbox Evasion (long sleeps, debugger and disk-size checks)
- T1105 - Ingress Tool Transfer (next stage downloaded)
- T1102 - Web Service (OneDrive used to host the payload)

## Recommended Actions
- Block both SHA256 hashes in EDR/antivirus and the C2 domain solouro[.]cf at the proxy/DNS
- Quarantine all emails with `quotation.iso` or the same subject pattern; purge from mailboxes
- Block or quarantine ISO/IMG/VHD attachments at the email gateway - businesses rarely send them
- Search EDR for the hashes, the `makave` filename and connections to solouro[.]cf; any hit means a
  likely infected host -> isolate it, investigate, and reimage
- Report the OneDrive link to Microsoft for takedown
- Consider disabling automatic ISO mounting for standard users via Group Policy
- Note moss.it's DMARC policy is p=none, which let the spoofed email through - DMARC only protects
  when the domain owner enforces it

## Lessons Learned
- Container files (ISO, IMG, VHD) are used to bypass filters and Mark-of-the-Web
- Hash the payload inside the container too - the container hash changes, the payload hash often doesn't
- Recognise empty-file hashes (`d41d8cd9...` / `e3b0c442...`) as a sign the command hashed nothing
- Different engines may name different families; weigh the evidence and state your confidence
- Not every contacted domain is an IOC - filter out legitimate services like certificate checks
- Malware can be analysed safely without running it, by using hashes and existing sandbox reports
