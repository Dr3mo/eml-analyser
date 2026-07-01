# Security Policy

## Scope

This tool is designed to safely parse potentially malicious `.eml` files on an analyst workstation. In-scope security issues include (but are not limited to):

- Parser bugs that could allow a crafted `.eml` to trigger unintended behaviour (crashes, resource exhaustion, unexpected file writes, arbitrary code execution)
- Path traversal or filename-handling issues in report output
- Any way to make the tool execute, render, or externally fetch content from an input `.eml`
- Any deviation from the safety model described in the README (network requests, disk writes of attachment payloads, dynamic code execution)

## Reporting a vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, use GitHub's private vulnerability reporting feature:

1. Go to the **Security** tab of this repository
2. Click **Report a vulnerability**
3. Fill in the details

This keeps the report private between you and the maintainer while a fix is developed.

## What to include

A useful report will typically include:

- A description of the issue and its impact
- Steps to reproduce (a minimal sanitised `.eml` sample if applicable)
- The Python version and OS you observed it on
- Any suggested mitigation

## Response

This is a solo-maintained project, so please allow up to **7 days** for an initial response. I aim to acknowledge reports within that window and provide a fix or mitigation timeline shortly after.

## Disclosure

I prefer coordinated disclosure. Once a fix is available and shipped, feel free to publish details of the finding — credit will be given in the release notes unless you prefer to remain anonymous.

## Out of scope

- Reports based on running the tool in a browser or exposing it as a web service (this is a local CLI utility; running it as an internet-exposed service is not supported)
- Reports about dependencies (please report those upstream to the dependency maintainer)
- Feature requests, general bug reports, or non-security issues — please use the [Issues](../../issues) tab for those
