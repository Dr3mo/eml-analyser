# EML Analyser

A local, offline phishing triage tool for SOC and incident response analysts. Takes a suspicious `.eml` file, parses the headers safely, and produces a structured HTML report covering sender identity, email authentication, routing, security gateway verdicts, URLs, attachments, and indicators of compromise.

Built for the "I've just been forwarded a suspicious email, tell me what's going on with it" moment.

## Features

- **Sender identity analysis** — visible From, envelope sender (P1), Reply-To, DKIM signing domain, and SPF `smtp.mailfrom` domain, with three-state alignment classification (exact match / root-domain match / mismatch). A root-domain match (e.g. `amazon.co.uk` vs `bounces.amazon.co.uk`) is flagged for information but not scored, which avoids false positives on Reply-To and P1/P2 subdomain differences
- **Email authentication summary** — SPF, DKIM, and DMARC results with additional notes for common misalignment patterns, labelled with envelope sender (P1) / Visible From (P2) so they cross-reference the Sender Identity card
- **Received-hop analysis** — every hop broken down into sender host, sender IP, receiver host, receiver IP, TLS status, and timestamp, with hop 1 as the origin
- **Security gateway verdicts** — parses Microsoft `SCL`, `PCL`, `BCL`, `X-Forefront-Antispam-Report`, `X-Microsoft-Antispam`, `Auth-As`, and Google `X-Gm-Spam` / `X-Gm-Phishy` headers with human-readable meanings
- **Originating-IP header claims** — surfaces `X-Sender-IP`, `X-Originating-IP`, `X-Mailgun-Sending-Ip`, and similar headers so they can be cross-referenced against the Received chain to spot spoofing
- **URL extraction and defanging** — CyberChef-compatible defanging (`hxxps[://]example[.]com`), with visible-text-versus-href mismatch detection
- **Attachment metadata** — filename, size, SHA-256, MD5, extension analysis, double-extension detection, and risk level. **Payloads are never written to disk.**
- **Weighted risk scoring** — real signals only (DMARC fail, URL mismatch, high-risk attachment, gateway PHSH verdict, sender-domain mismatch, SPF/DKIM fail, SCL/BCL scores). Contributing factors are listed under the risk banner for transparency.
- **IOC extraction** — domains, IPs (IPv4 and IPv6, e.g. `2001[:]db8[:][:]1`), URLs, email addresses, and file hashes, all defanged, ready to paste into a ticket or hunt query. Each IOC has its own copy button (neutral = defanged copy). Domains, IPs, email addresses and URLs also have a red copy button for the original live value, which asks for confirmation first to prevent accidentally pasting a live malicious link
- **Auto-opens the HTML report** in your default browser when finished

## Screenshots

These screenshots were generated from the sample emails in the [`samples/`](samples/) directory — running the tool against them will produce reports identical to what you see below.

Below are the reports generated from the two sample emails included with this project — one clean, one obvious phishing — to illustrate what the tool produces end to end.


### Clean email

*Overall risk banner, verdict cards, and header summary for a legitimate marketing email — LOW risk, no contributing factors. The amber **Sender Root-Domain Match** tile shows the DKIM domain (`example.org`) shares a root domain with the From domain (`marketing.example.org`) — informational, not scored.*
![Overview and verdict cards for a clean email](screenshots/01_benign_overview.png)

*Sender Identity card with the Root-Domain Match (Different Subdomain) note, and the Email Authentication table whose Additional Notes explain the alignment in P1/P2 terms.*
![Sender identity with root-domain match and authentication notes](screenshots/10_benign_sender_auth.png)

*Per-hop breakdown of the Received chain, with sender and receiver split cleanly and TLS badges on every hop.*
![Received-hop routing chain](screenshots/02_benign_routing.png)

*Microsoft SCL and BCL scores parsed with human-readable meanings, plus the Originating-IP Header Claims table for cross-referencing.*
![Security gateway verdicts](screenshots/03_benign_gateway.png)


### Phishing email

*HIGH risk banner with the Contributing Factors panel listing every triggered indicator and its weight — full transparency behind the score.*
![Overview and contributing factors panel for a phishing email](screenshots/04_phishing_overview.png)

*Sender Identity card showing the Visible From (P2), envelope sender (P1), Reply-To, and DKIM domain — with a mismatch alert when they do not share a root domain — followed by the Email Authentication table, where the Additional Notes tie the DMARC failure back to the Visible From (P2) domain.*
![Sender identity with domain mismatch alert and authentication results](screenshots/05_phishing_sender.png)

*URLs table flagging a visible-text-vs-actual-href mismatch — the visible link claimed to go to `microsoftonline.example` but the actual destination was a credential-harvesting host.*
![URL display-vs-href mismatch detection](screenshots/06_phishing_urls.png)

*Attachment section showing metadata, hashes, and risk notes for a suspicious HTML attachment — payload is never written to disk.*
![Attachment metadata and risk assessment](screenshots/07_phishing_attachment.png)

*Defanged domains, IPs (IPv4 and IPv6), email addresses, URLs, and file hashes. Each IOC has a neutral copy button for the defanged value and a red button, with the same symbol, for the original live value. **Copy all (defanged)** grabs the whole block for a ticket.*
![Indicators of Compromise section with copy buttons](screenshots/08_phishing_iocs.png)

*Clicking a red button opens this warning before anything is copied. Cancel has focus, so pressing Enter or Escape copies nothing, which prevents live malicious IOCs being pasted somewhere by accident.*
![Warning shown before copying a live IOC](screenshots/09_phishing_copy_original_warning.png)

## Safety model

This tool is designed to run on an analyst workstation without adding risk:

- Attachments are **never written to disk**. Payloads are decoded to memory for hashing only, then discarded.
- The tool makes **no network requests**. No VirusTotal lookups, no DNS resolution, no URL fetches — everything is local.
- **No dynamic code execution** anywhere. No `eval`, `exec`, `subprocess`, `os.system`, or `os.startfile` on the source `.eml`.
- **All URLs in the report are defanged** so accidental clicks in the browser don't reach the destination. Copying a live (un-defanged) IOC needs the red copy button plus a confirmation dialog.
- **The report's only script is the built-in copy helper**, pinned by a SHA-256 hash in a Content-Security-Policy. No other script, remote resource, form or image can load in the report, even if an email contains crafted content.
- The **email parser uses Python's `policy.compat32`** for robustness against malformed input.

For sandbox extraction of attachment payloads (a higher-risk operation), a separate tool is recommended — this analyser deliberately stays in the read-only triage lane.

## Requirements

- Python 3.8 or newer
- Optional: `beautifulsoup4` for improved HTML/URL parsing in email bodies (falls back to regex if absent)

## Installation

Clone or download this repository, then optionally install the recommended dependency:

```bash
pip install -r requirements.txt
```

That's it. The tool is a single self-contained script.

Try it immediately against one of the included sample emails to see what the tool produces:

```bash
python eml_analyser.py samples/sample_benign.eml
python eml_analyser.py samples/sample_phishing.eml
```

## Usage

Basic:

```bash
python eml_analyser.py suspicious.eml
```

The tool will parse the email, print a quick summary to the terminal, generate an HTML report next to the input file (e.g. `suspicious_analysis.html`), and open it in your default browser.

### Command-line options

| Flag              | Purpose                                                     |
| ----------------- | ----------------------------------------------------------- |
| `--html PATH`     | Custom output path for the HTML report                      |
| `--json PATH`     | Also write a JSON file with all parsed data and IOCs        |
| `--no-open`       | Do not auto-open the browser (default is to open)           |
| `-q`, `--quiet`   | Suppress the terminal summary                               |

### Examples

Just triage and open the report:

```bash
python eml_analyser.py suspicious.eml
```

Batch mode, no browser, JSON output for tooling:

```bash
python eml_analyser.py suspicious.eml --no-open --json iocs.json -q
```

Custom output location:

```bash
python eml_analyser.py suspicious.eml --html C:\cases\ticket-1234\report.html
```

## What the report contains

The HTML report is a dark-mode, single-file document (no external assets; the only JavaScript is a small, CSP-pinned clipboard helper for the IOC copy buttons) with these sections:

1. **Header summary** — subject, from, to, date, message-ID, auth summary
2. **Overall risk banner** — HIGH / MEDIUM / LOW with contributing factors
3. **Analyst verdict helper** — quick-glance verdict cards
4. **Sender identity** — with alignment analysis
5. **Email authentication** — SPF / DKIM / DMARC table with additional notes
6. **Email routing** — per-hop breakdown with sender/receiver split and TLS status
7. **Security gateway verdicts** — Microsoft/Google spam and phishing scores
8. **Originating-IP header claims** — cross-reference table for spoofing detection
9. **URLs found** — with defanged versions and mismatch flags
10. **Attachments** — metadata and risk assessment (no payloads written)
11. **Indicators of compromise** — per-IOC copy buttons, a red confirm-first button for live domains, IPs, emails and URLs, and a "Copy all (defanged)" button
12. **Raw headers** — collapsible full-header view

## Risk scoring

Real signals only. No points for the mere presence of URLs or attachments (a common false-positive source in other tools).

| Weight         | Signal                                                                                                                            |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| **3 (strong)** | DMARC fail, URL display/destination mismatch, high-risk attachment (executable/macro), gateway PHSH/SPOOF/MALW verdict, SCL >= 9  |
| **2 (moderate)** | Sender-domain mismatch, SPF fail/softfail, DKIM fail, SCL 5-8                                                                   |
| **1 (weak)**   | Suspicious attachment extension without explicit high-risk indicators                                                             |

Thresholds: **5+ = HIGH**, **2 to 4 = MEDIUM**, **0 to 1 = LOW**.

All contributing factors and their individual weights are listed under the risk banner in the report, so analysts can see exactly why a score came out the way it did.

## What this tool does not do

Deliberate scope limitations to keep it focused and safe:

- No attachment payload extraction to disk (use a separate sandbox tool)
- No network lookups (VirusTotal, Whois, DNS, reputation, etc.) — keeps it fully offline
- No malware detonation or execution
- No live monitoring or mailbox integration
- No API — CLI only

## Development notes

The tool is a single Python file with no runtime state, no threads, and no framework dependency. It follows a straightforward pipeline: parse EML, analyse each section, generate report, open browser. Each section (sender, auth, hops, MS headers, links, attachments, IOCs) is an independent function that takes the parsed message and returns a dictionary, making it easy to reuse individual analyses in other contexts.

Regex patterns for URLs, IPv4, and IPv6 are kept paste-resilient (no end-of-line anchors, no walrus operators, no cryptic special characters) so the source survives copy-paste and download round-trips cleanly.

## Contributing

Issues and pull requests are welcome. For substantial changes, please open an issue first to discuss what you have in mind.

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

## Disclaimer

This tool is provided as an analyst aid. It is not a replacement for a dedicated email security platform, sandbox, or professional judgement. Verdicts and risk scores are heuristic and should be treated as one signal among many during triage.
