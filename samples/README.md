# Sample Emails

This folder contains synthetic `.eml` files for demonstrating and testing the EML Analyser. They are safe to commit, share, and reuse.

## Files

| Sample | Purpose | Expected verdict |
| --- | --- | --- |
| `sample_benign.eml` | A legitimate marketing email with clean authentication, registered-domain subdomain alignment, and safe URLs. | LOW risk, 0 indicators |
| `sample_phishing.eml` | An account-lockout phishing lure with DMARC fail, sender-domain mismatches across every identity header, a URL display-vs-href mismatch, and a suspicious HTML attachment. | HIGH risk, multiple indicators |

## Safety notes

Every IP address, domain, and identifier in these samples comes from an IANA-reserved documentation range. Nothing in these files resolves to or targets a real host.

- **IPv4 addresses** come from `203.0.113.0/24` and `198.51.100.0/24` — reserved by [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) for documentation. Also `10.0.0.0/8` (private, [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918)) for internal-looking receiving IPs.
- **IPv6 addresses** come from `2001:db8::/32` — reserved by [RFC 3849](https://www.rfc-editor.org/rfc/rfc3849) for documentation.
- **Domains** use `.example`, `.test`, and `example.org`/`example.com` — reserved by [RFC 2606](https://www.rfc-editor.org/rfc/rfc2606) for documentation and testing.
- **The "phishing" attachment** is a base64-encoded HTML file whose contents are a plain-text disclaimer stating that it is a sample. It is not an actual credential harvester or malicious payload.
- **DKIM signatures and message body hashes** are placeholder strings, not real cryptographic material.

## Usage

Run the tool against either sample from the project root:

```bash
python eml_analyser.py samples/sample_benign.eml
python eml_analyser.py samples/sample_phishing.eml
```

Each will produce a `sample_*_analysis.html` report in the `samples/` folder and open it in your browser.

## Reproducing the screenshots

The images in the main README under the "Screenshots" section were captured directly from the reports these samples produce. Running the tool against them should yield visually identical output on any machine.
