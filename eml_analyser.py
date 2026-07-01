#!/usr/bin/env python3
"""
EML Phishing Analyser - SOC / IR Triage Utility

Usage:
    python eml_analyser.py suspicious.eml
    python eml_analyser.py suspicious.eml --open
    python eml_analyser.py suspicious.eml --html out.html --json iocs.json

Setup:
    Python 3.8+ required
    pip install beautifulsoup4   (optional, better HTML/URL parsing)

Safety:
    Reads metadata and hashes only. Does NOT open attachments, decode
    attachment payloads to disk, load remote resources, render HTML, or
    execute any content from the .eml. Attachment presence and metadata
    are reported; payloads are never written.

    For attachment extraction to disk (sandbox prep), use a separate
    higher-risk tool intended for lab/VM use only.
"""

import sys
import os
import re
import json
import hashlib
import html as _html
import webbrowser
import argparse
import ipaddress
from datetime import datetime
from email import policy
from email.parser import BytesParser
from email.header import decode_header, make_header
from urllib.parse import urlparse

try:
    from bs4 import BeautifulSoup
    _BS4 = True
except ImportError:
    _BS4 = False


# ============================================================================
# CONSTANTS
# ============================================================================

SUSPICIOUS_EXTS = frozenset({
    '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.cpl', '.reg', '.url',
    '.js', '.jse', '.vbs', '.vbe', '.wsf', '.hta', '.ps1',
    '.iso', '.img', '.lnk',
    '.html', '.htm', '.svg',
    '.docm', '.xlsm', '.pptm', '.dotm',
    '.zip', '.rar', '.7z', '.gz', '.tar',
    '.jar', '.msi', '.dll',
})

MS_SCL = {
    '-1': 'Trusted/whitelisted',
    '0': 'Clean',
    '1': 'Clean',
    '5': 'Spam',
    '6': 'Spam',
    '9': 'High confidence spam',
}

MS_CAT = {
    'NONE': 'No category',
    'BULK': 'Bulk email',
    'DIMP': 'Domain impersonation',
    'GIMP': 'Lookalike domain',
    'HPHSH': 'High confidence phishing',
    'HPHISH': 'High confidence phishing',
    'HSPM': 'High confidence spam',
    'MALW': 'Malware',
    'PHSH': 'Phishing',
    'SPM': 'Spam',
    'SPOOF': 'Spoofing',
    'UIMP': 'User impersonation',
}

MS_BCL = {
    '0': 'Trusted bulk sender (whitelisted)',
    '1': 'Low complaint',
    '2': 'Low complaint',
    '3': 'Low complaint',
    '4': 'Moderate complaint',
    '5': 'Moderate complaint',
    '6': 'Moderate complaint',
    '7': 'Moderate complaint',
    '8': 'High complaint',
    '9': 'High complaint',
}

# Regex patterns
URL_PATTERN = r'https?://[^\s<>"\'{}|\\^`\[\]]{5,}|ftp://[^\s<>"\'{}|\\^`\[\]]{5,}|www\.[a-zA-Z0-9][^\s<>"\'{}|\\^`\[\]]{4,}'
URL_RE = re.compile(URL_PATTERN, re.I)

IPV4_PATTERN = r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b'
IPV4_RE = re.compile(IPV4_PATTERN)

# IPv6 candidate regex - intentionally permissive. Real validation is done
# via ipaddress.IPv6Address() in _is_valid_ipv6() to reject false positives
# like timestamps (14:23:45) and MAC addresses (aa:bb:cc:dd:ee:ff).
IPV6_PATTERN = r'(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}'
IPV6_RE = re.compile(IPV6_PATTERN)

# Curated multi-part TLD list for accurate registered-domain extraction
_MULTI_TLDS = frozenset({
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'net.uk', 'sch.uk', 'nhs.uk', 'police.uk', 'mod.uk',
    'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
    'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz',
    'co.za', 'org.za', 'net.za', 'gov.za', 'ac.za',
    'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
    'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
    'com.hk', 'net.hk', 'org.hk', 'gov.hk', 'edu.hk',
    'com.sg', 'net.sg', 'org.sg', 'gov.sg', 'edu.sg',
    'com.mx', 'com.ar', 'com.tr', 'com.tw', 'com.my', 'com.ph',
})


# ============================================================================
# HELPERS
# ============================================================================

def _is_valid_ipv6(s):
    """
    Strict IPv6 validation via stdlib ipaddress module.
    Rejects timestamps like '14:23:45', MAC addresses like 'aa:bb:cc:dd:ee:ff',
    and any other non-IPv6 string that happens to look colony.
    """
    try:
        ipaddress.IPv6Address(s)
        return True
    except (ValueError, ipaddress.AddressValueError):
        return False


def _is_public_ipv4(ip):
    """Return True if IP is a globally routable public IPv4 address."""
    try:
        parts = [int(x) for x in ip.split('.')]
        if len(parts) != 4 or any(p < 0 or p > 255 for p in parts):
            return False
        a, b = parts[0], parts[1]
        if a == 10:
            return False
        if a == 127:
            return False
        if a == 0:
            return False
        if a >= 224:
            return False
        if a == 169 and b == 254:
            return False
        if a == 172 and 16 <= b <= 31:
            return False
        if a == 192 and b == 168:
            return False
        if a == 100 and 64 <= b <= 127:
            return False
        return True
    except (ValueError, AttributeError):
        return False


def registered_domain(host):
    """Extract registered domain accounting for multi-part TLDs."""
    if not host:
        return ''
    host = str(host).lower().strip().rstrip('.')
    parts = host.split('.')
    if len(parts) < 2:
        return host
    last_two = '.'.join(parts[-2:])
    if last_two in _MULTI_TLDS and len(parts) >= 3:
        return '.'.join(parts[-3:])
    return last_two


def domain_relation(d1, d2):
    """Classify relationship between two domains: exact, subdomain, or mismatch."""
    if not d1 or not d2:
        return 'mismatch'
    d1 = d1.lower().strip().rstrip('.')
    d2 = d2.lower().strip().rstrip('.')
    if d1 == d2:
        return 'exact'
    r1 = registered_domain(d1)
    r2 = registered_domain(d2)
    if r1 == r2 and r1:
        return 'subdomain'
    return 'mismatch'


def _decode_hdr(v):
    if not v:
        return ''
    try:
        return str(make_header(decode_header(str(v))))
    except Exception:
        return str(v)


def _extract_addr(raw):
    raw = str(raw or '')
    m = re.search(r'<([^>]+)>', raw)
    if m:
        name = re.sub(r'\s*<[^>]+>', '', raw).strip().strip('"\'')
        return name, m.group(1).strip()
    return '', raw.strip()


def _domain(addr):
    s = str(addr)
    if '@' in s:
        return s.split('@')[-1].lower().strip()
    return ''


def defang(url):
    """CyberChef-style defang: hxxps[://]example[.]com"""
    s = str(url)
    s = s.replace('https://', 'hxxps[://]')
    s = s.replace('http://', 'hxxp[://]')
    s = s.replace('ftp://', 'fxp[://]')
    s = s.replace('mailto:', 'mailto[:]')
    s = s.replace('.', '[.]')
    return s


def defang_email(e):
    return str(e).replace('@', '[@]').replace('.', '[.]')


def defang_ip(ip):
    return str(ip).replace('.', '[.]')


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def md5(b):
    return hashlib.md5(b).hexdigest()


def fsize(n):
    for u in ('B', 'KB', 'MB', 'GB'):
        if n < 1024:
            return '{:.1f} {}'.format(n, u)
        n /= 1024
    return '{:.1f} GB'.format(n)


def esc(t):
    return _html.escape(str(t))


def badge(result, cls=None):
    r = str(result).lower()
    if cls is None:
        if r in ('pass', 'passed', 'tls'):
            cls = 'pass'
        elif r in ('fail', 'failed', 'hardfail'):
            cls = 'fail'
        elif r in ('softfail', 'neutral', 'permerror', 'temperror', 'no tls'):
            cls = 'warn'
        else:
            cls = 'unknown'
    return '<span class="badge {}">{}</span>'.format(cls, esc(str(result).upper()))


# ============================================================================
# EML PARSING
# ============================================================================

def parse_eml(path):
    with open(path, 'rb') as f:
        return BytesParser(policy=policy.compat32).parse(f)


def hdr(msg, name, default=''):
    v = msg.get(name)
    if v:
        return _decode_hdr(str(v))
    return default


def hdrs(msg, name):
    all_vals = msg.get_all(name) or []
    return [str(v) for v in all_vals]


# ============================================================================
# 1. SENDER IDENTITY
# ============================================================================

def analyse_sender(msg):
    name, from_addr = _extract_addr(hdr(msg, 'From'))
    from_domain = _domain(from_addr)

    rp = hdr(msg, 'Return-Path').strip('<>').strip()
    rp_domain = _domain(rp)

    _, rt_addr = _extract_addr(hdr(msg, 'Reply-To'))
    rt_domain = _domain(rt_addr)

    dkim_domain = ''
    dk = hdr(msg, 'DKIM-Signature')
    if dk:
        m = re.search(r'd=([^;\s]+)', dk)
        if m:
            dkim_domain = m.group(1).strip().rstrip(';')

    auth_all = ' '.join(hdrs(msg, 'Authentication-Results'))
    spf_domain = ''
    m = re.search(r'smtp\.mailfrom=([^\s;]+)', auth_all, re.I)
    if m:
        val = m.group(1).strip()
        # smtp.mailfrom may be either an email address or a bare domain
        spf_domain = (val.split('@')[-1] if '@' in val else val).lower()

    checks = []
    pairs = [
        ('Return-Path', rp_domain),
        ('Reply-To', rt_domain),
        ('DKIM domain', dkim_domain),
        ('SPF domain', spf_domain),
    ]
    for label, other in pairs:
        if other:
            rel = domain_relation(from_domain, other)
        else:
            rel = 'none'
        checks.append({'label': label, 'domain': other, 'relation': rel})

    mismatches = []
    subdomain_matches = []
    for c in checks:
        if c['relation'] == 'mismatch':
            mismatches.append('Header From ({}) != {} ({})'.format(from_domain, c['label'], c['domain']))
        elif c['relation'] == 'subdomain':
            subdomain_matches.append('{} ({}) shares registered domain with From'.format(c['label'], c['domain']))

    return dict(
        display_name=name, from_addr=from_addr, from_domain=from_domain,
        return_path=rp, rp_domain=rp_domain,
        reply_to=rt_addr, rt_domain=rt_domain,
        dkim_domain=dkim_domain, spf_domain=spf_domain,
        checks=checks, mismatches=mismatches, subdomain_matches=subdomain_matches,
    )


# ============================================================================
# 2. AUTHENTICATION
# ============================================================================

def parse_auth(msg):
    combined = ' '.join(hdrs(msg, 'Authentication-Results'))

    def get_r(proto):
        pattern = r'\b' + proto + r'=(\S+)'
        m = re.search(pattern, combined, re.I)
        if m:
            return m.group(1).rstrip(';').lower()
        return 'none'

    spf = {'result': get_r('spf'), 'domain': ''}
    m = re.search(r'smtp\.mailfrom=([^\s;]+)', combined, re.I)
    if m:
        spf['domain'] = m.group(1)
    rspf = hdr(msg, 'Received-SPF')
    if rspf and spf['result'] == 'none':
        m = re.match(r'(\w+)', rspf)
        if m:
            spf['result'] = m.group(1).lower()

    dkim = {'result': get_r('dkim'), 'domain': ''}
    m = re.search(r'header\.d=([^\s;]+)', combined, re.I)
    if m:
        dkim['domain'] = m.group(1)

    dmarc = {'result': get_r('dmarc'), 'domain': '', 'action': ''}
    m = re.search(r'header\.from=([^\s;]+)', combined, re.I)
    if m:
        dmarc['domain'] = m.group(1)
    m = re.search(r'dmarc=[^;]+?action=([^\s;]+)', combined, re.I)
    if m:
        dmarc['action'] = m.group(1)

    return {'spf': spf, 'dkim': dkim, 'dmarc': dmarc}


# ============================================================================
# 3. RECEIVED HOPS
# ============================================================================

def parse_hops(msg):
    """
    Parse Received: headers into structured hops.
    Hop 1 = sending origin (least trusted).
    Higher hops = your own trusted mail infrastructure.

    IP extraction strategy:
        - Sending IP comes from the parens directly after 'from HOST'
        - Receiving IP comes from the parens directly after 'by HOST'
        - Other parens (e.g. '(version=TLS1_3, cipher=...)') and bare
          Exchange message IDs (e.g. 'id 15.21.159.10') are ignored.
        - IPv4 is range-validated by regex.
        - IPv6 is validated by the stdlib ipaddress module.
    """
    hops = []
    received_headers = list(reversed(hdrs(msg, 'Received')))
    # Capture parens that follow 'from HOST' or 'by HOST' specifically
    from_paren_re = re.compile(r'from\s+\S+\s*\(([^()]+)\)', re.I)
    by_paren_re = re.compile(r'by\s+\S+\s*\(([^()]+)\)', re.I)
    # TLS detection matches TLS1_2 / TLS1_3, TLS_AES_..., HTTPS, STARTTLS, etc.
    tls_re = re.compile(r'TLS[\d_]|version=TLS|cipher=TLS|STARTTLS|SMTPS|\bHTTPS\b|using TLS|\bTLS\b', re.I)

    def extract_ips(text):
        """Extract validated IPv4 and IPv6 from a chunk of text."""
        ips = set()
        for ip in IPV4_RE.findall(text):
            ips.add(ip)
        for cand in IPV6_RE.findall(text):
            cand = cand.strip()
            if _is_valid_ipv6(cand):
                ips.add(cand)
        return sorted(ips)

    for i, raw in enumerate(received_headers):
        h = dict(
            index=i + 1,
            raw=raw,
            sending_host='',
            sending_ips=[],
            receiving_host='',
            receiving_ips=[],
            timestamp='',
            tls=False,
            helo='',
        )

        # Split off the timestamp (everything after the final semicolon)
        if ';' in raw:
            scan_text, _, ts_text = raw.rpartition(';')
            h['timestamp'] = ts_text.strip()
        else:
            scan_text = raw

        # Sending host
        m = re.search(r'from\s+([^\s\(\)]+)', scan_text, re.I)
        if m:
            h['sending_host'] = m.group(1)

        # Sending IPs - parens directly after 'from HOST'
        m = from_paren_re.search(scan_text)
        if m:
            h['sending_ips'] = extract_ips(m.group(1))

        # Receiving host
        m = re.search(r'by\s+([^\s\(\)]+)', scan_text, re.I)
        if m:
            h['receiving_host'] = m.group(1)

        # Receiving IPs - parens directly after 'by HOST'
        m = by_paren_re.search(scan_text)
        if m:
            h['receiving_ips'] = extract_ips(m.group(1))

        # HELO/EHLO
        m = re.search(r'(?:HELO|EHLO)\s+(\S+)', scan_text, re.I)
        if m:
            h['helo'] = m.group(1)

        # TLS indicator
        if tls_re.search(raw):
            h['tls'] = True

        hops.append(h)
    return hops


# ============================================================================
# 4. MICROSOFT / GOOGLE HEADERS
# ============================================================================

def parse_ms_headers(msg):
    r = {}
    for f in ('SCL', 'PCL', 'BCL', 'AuthAs'):
        v = hdr(msg, 'X-MS-Exchange-Organization-' + f)
        if v:
            r[f] = v.strip()

    # X-Microsoft-Antispam often carries BCL/SCL inline as 'BCL:4;ARA:...;'
    # Use it as a fallback when the dedicated X-MS-Exchange-Organization-*
    # headers are absent (common on inbound mail from external tenants).
    msa = hdr(msg, 'X-Microsoft-Antispam')
    if msa:
        msa_fields = {}
        for pair in msa.split(';'):
            if ':' in pair:
                k, v = pair.strip().split(':', 1)
                msa_fields[k.strip().upper()] = v.strip()
        for f in ('SCL', 'PCL', 'BCL'):
            if f not in r and f in msa_fields:
                r[f] = msa_fields[f]

    ff = hdr(msg, 'X-Forefront-Antispam-Report')
    if ff:
        r['forefront'] = {}
        for pair in ff.split(';'):
            if ':' in pair:
                k, v = pair.strip().split(':', 1)
                r['forefront'][k.strip().upper()] = v.strip()

    for src in ('X-Gm-Spam', 'X-Gm-Phishy',
                'X-Originating-IP', 'X-Sender-IP', 'X-Source-IP',
                'X-Originator-IP', 'X-Mailgun-Sending-Ip',
                'X-Mailer', 'X-Report-Abuse-To'):
        v = hdr(msg, src)
        if v:
            r[src] = v.strip()

    return {k: v for k, v in r.items() if v}


# ============================================================================
# 5. BODIES + URLs
# ============================================================================

def get_bodies(msg):
    plain = ''
    html_body = ''
    for part in msg.walk():
        cd = str(part.get('Content-Disposition', '')).lower()
        if 'attachment' in cd:
            continue
        ct = part.get_content_type()
        if ct.startswith('multipart/'):
            continue
        pay = part.get_payload(decode=True)
        if not pay:
            continue
        cs = part.get_content_charset() or 'utf-8'
        txt = pay.decode(cs, errors='replace')
        if ct == 'text/plain' and not plain:
            plain = txt
        elif ct == 'text/html' and not html_body:
            html_body = txt
    return plain, html_body


def extract_links(html_body, plain_body):
    links = []
    seen = set()

    def add(visible, href, mismatch=False):
        href = str(href).strip()
        if not href or href in seen:
            return
        seen.add(href)
        links.append(dict(
            visible=str(visible)[:120],
            href=href,
            defanged=defang(href),
            domain=urlparse(href).netloc,
            mismatch=mismatch,
        ))

    if html_body:
        if _BS4:
            soup = BeautifulSoup(html_body, 'html.parser')
            for a in soup.find_all('a', href=True):
                href = a['href'].strip()
                vis = a.get_text(strip=True)
                if not re.match(r'https?://', href, re.I):
                    continue
                mm = False
                if re.match(r'https?://', vis, re.I):
                    if urlparse(vis).netloc != urlparse(href).netloc:
                        mm = True
                add(vis or href, href, mm)
            for u in URL_RE.findall(soup.get_text()):
                add(u, u)
        else:
            for href in re.findall(r'href=["\']([^"\']+)["\']', html_body, re.I):
                if re.match(r'https?://', href, re.I):
                    add(href, href)
            for u in URL_RE.findall(html_body):
                add(u, u)

    if plain_body:
        for u in URL_RE.findall(plain_body):
            add(u, u)

    return links


# ============================================================================
# 6. ATTACHMENT METADATA (no payload writes - report presence only)
# ============================================================================

def analyse_attachments(msg):
    """
    Inspect attachments and report metadata only.
    Payloads are decoded to memory for hashing, then discarded - never written.
    """
    atts = []
    for part in msg.walk():
        cd = str(part.get('Content-Disposition', '')).lower()
        fname = part.get_filename()
        ct = part.get_content_type()
        if ct.startswith('multipart/'):
            continue
        if not ('attachment' in cd or ('inline' in cd and fname) or fname):
            continue
        pay = part.get_payload(decode=True)
        if pay is None:
            continue

        fname = _decode_hdr(fname) if fname else 'unnamed'
        ext = os.path.splitext(fname.lower())[1]
        stem = os.path.splitext(fname)[0]
        double_ext = bool(re.search(r'\.[a-zA-Z0-9]{2,5}', stem))

        risks = []
        if ext in SUSPICIOUS_EXTS:
            risks.append('Suspicious extension: ' + ext)
        if ext in {'.html', '.htm', '.svg'}:
            risks.append('Can be used for credential harvesting')
        if ext in {'.docm', '.xlsm', '.pptm', '.dotm'}:
            risks.append('Macro-enabled Office file')
        if ext in {'.exe', '.scr', '.bat', '.cmd', '.ps1', '.hta', '.com'}:
            risks.append('Executable - HIGH RISK')
        if ext in {'.zip', '.rar', '.7z', '.gz'}:
            risks.append('Archive - may conceal payload')
        if double_ext:
            risks.append('Possible double extension (e.g. invoice.pdf.exe)')

        if any('HIGH' in r or 'Executable' in r or 'Macro' in r for r in risks):
            level = 'HIGH'
        elif risks:
            level = 'MEDIUM'
        else:
            level = 'LOW'

        if 'attachment' in cd:
            disposition = 'attachment'
        else:
            disposition = 'inline'

        atts.append(dict(
            filename=fname,
            content_type=ct,
            size=len(pay),
            size_human=fsize(len(pay)),
            sha256=sha256(pay),
            md5=md5(pay),
            ext=ext,
            disposition=disposition,
            double_ext=double_ext,
            risks=risks,
            level=level,
            extracted=False,  # explicit: this tool never writes payload to disk
        ))
        # Free the payload bytes immediately - they are not retained.
        del pay
    return atts


# ============================================================================
# 7. IOCs
# ============================================================================

def make_iocs(sender, hops, links, atts, msg):
    """Collect indicators of compromise. Only public IPs are included."""
    domains = set()
    ips = set()
    urls = set()
    emails = set()

    for f in ('from_addr', 'return_path', 'reply_to'):
        v = sender.get(f, '')
        if v and '@' in v:
            emails.add(v)
            domains.add(_domain(v))
    for f in ('dkim_domain', 'spf_domain'):
        v = sender.get(f, '')
        if v:
            domains.add(v)

    for h in hops:
        for ip in h.get('sending_ips', []):
            if ':' in ip:
                # Already validated as IPv6 in parse_hops
                ips.add(ip)
            elif _is_public_ipv4(ip):
                ips.add(ip)

    for hdr_name in ('X-Originating-IP', 'X-Sender-IP', 'X-Originator-IP',
                     'X-Source-IP', 'X-Mailgun-Sending-Ip'):
        v = hdr(msg, hdr_name)
        if v:
            for ip in IPV4_RE.findall(v):
                if _is_public_ipv4(ip):
                    ips.add(ip)
            for cand in IPV6_RE.findall(v):
                if _is_valid_ipv6(cand):
                    ips.add(cand)

    for l in links:
        urls.add(l['href'])
        if l['domain']:
            domains.add(l['domain'])
        for ip in IPV4_RE.findall(l['domain']):
            if _is_public_ipv4(ip):
                ips.add(ip)

    hashes = [
        {'filename': a['filename'], 'sha256': a['sha256'], 'md5': a['md5']}
        for a in atts
    ]

    return dict(
        domains=sorted(d for d in domains if d),
        urls=sorted(urls),
        ips=sorted(ips),
        emails=sorted(emails),
        hashes=hashes,
    )


# ============================================================================
# 8. HTML REPORT
# ============================================================================

_CSS = """
:root{--bg:#0d1117;--s1:#161b22;--s2:#21262d;--bd:#30363d;--tx:#c9d1d9;--mu:#8b949e;--ac:#58a6ff;--pass:#3fb950;--fail:#f85149;--warn:#e3b341}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--tx);font-family:'Segoe UI',system-ui,sans-serif;font-size:14px;line-height:1.6}
.wrap{max-width:1100px;margin:0 auto;padding:24px 16px}
.card{background:var(--s1);border:1px solid var(--bd);border-radius:8px;margin-bottom:16px;overflow:hidden}
.card-hd{padding:12px 18px;border-bottom:1px solid var(--bd);display:flex;align-items:center;gap:10px;font-weight:600;font-size:13px}
.card-bd{padding:16px 18px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.mbox{background:var(--s2);border-radius:6px;padding:10px 14px}
.ml{color:var(--mu);font-size:11px;text-transform:uppercase;letter-spacing:.5px}
.mv{font-size:13px;word-break:break-all;margin-top:2px}
.banner{border-radius:8px;padding:12px 18px;margin-bottom:16px;border:1px solid;display:flex;align-items:center;gap:10px;font-weight:600}
.banner.HIGH{background:rgba(248,81,73,.07);border-color:var(--fail);color:var(--fail)}
.banner.MEDIUM{background:rgba(227,179,65,.07);border-color:var(--warn);color:var(--warn)}
.banner.LOW{background:rgba(63,185,80,.07);border-color:var(--pass);color:var(--pass)}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--mu);font-size:11px;text-transform:uppercase;letter-spacing:.4px;padding:8px 10px;border-bottom:1px solid var(--bd)}
td{padding:7px 10px;border-bottom:1px solid var(--bd);vertical-align:top;word-break:break-all}
tr:last-child td{border-bottom:none}
tr:hover td{background:var(--s2)}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;letter-spacing:.4px}
.badge.pass{background:rgba(63,185,80,.15);color:var(--pass);border:1px solid rgba(63,185,80,.3)}
.badge.fail{background:rgba(248,81,73,.15);color:var(--fail);border:1px solid rgba(248,81,73,.3)}
.badge.warn{background:rgba(227,179,65,.15);color:var(--warn);border:1px solid rgba(227,179,65,.3)}
.badge.unknown{background:rgba(139,148,158,.1);color:var(--mu);border:1px solid rgba(139,148,158,.25)}
.frow{display:grid;grid-template-columns:195px 1fr;gap:8px;padding:7px 0;border-bottom:1px solid var(--bd);align-items:start}
.frow:last-child{border-bottom:none}
.fk{color:var(--mu);font-size:12px}
.fv{font-family:monospace;font-size:12px;word-break:break-all}
.alert{background:rgba(248,81,73,.07);border:1px solid rgba(248,81,73,.3);border-radius:6px;padding:10px 14px;margin-top:12px;color:#ff8a84}
.alert b{display:block;margin-bottom:5px}
.alert ul{margin-left:18px}
.hop{background:var(--s2);border:1px solid var(--bd);border-radius:6px;padding:12px;margin-bottom:8px}
.hop-hd{display:flex;align-items:center;gap:8px;margin-bottom:8px}
.hop-n{background:var(--ac);color:#000;border-radius:4px;min-width:22px;height:22px;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:11px}
.hop-t{font-weight:600;font-size:13px;flex:1}
.hg{display:grid;grid-template-columns:120px 1fr;gap:3px 12px;font-size:12px}
.hk{color:var(--mu)}
.hv{font-family:monospace;word-break:break-all}
.hop-time{text-align:center;color:var(--mu);font-size:11px;padding:4px 0 8px;border-bottom:1px dashed var(--bd);margin-bottom:10px;font-family:monospace;letter-spacing:.3px}
.hop-section{background:rgba(0,0,0,.18);border:1px solid rgba(255,255,255,.04);border-radius:5px;padding:8px 12px;margin:4px 0}
.hop-section-label{color:var(--ac);font-size:10px;text-transform:uppercase;letter-spacing:.6px;font-weight:700;margin-bottom:6px}
.hop-arrow{text-align:center;color:var(--ac);font-size:20px;line-height:1;margin:2px 0;opacity:.7}
.ioc{background:var(--s2);border:1px solid var(--bd);border-radius:6px;padding:14px;font-family:monospace;font-size:12px;white-space:pre;overflow-x:auto;line-height:1.9}
.df{color:var(--warn);font-family:monospace;font-size:11px;word-break:break-all}
.mu{color:var(--mu)}
.verdict{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px}
.vc{background:var(--s2);border-radius:6px;padding:12px;font-size:13px;border-left:3px solid}
.vc.yes{border-color:var(--fail)}
.vc.no{border-color:var(--pass)}
.vc.maybe{border-color:var(--warn)}
.vt{font-weight:600;margin-bottom:4px}
.vd{color:var(--mu);font-size:12px}
details>summary{cursor:pointer;list-style:none;padding:8px 0;color:var(--ac);font-size:13px;user-select:none}
details>summary::-webkit-details-marker{display:none}
pre.raw{background:var(--s2);border:1px solid var(--bd);border-radius:6px;padding:12px;font-family:monospace;font-size:11px;white-space:pre-wrap;word-break:break-all;line-height:1.6;max-height:420px;overflow-y:auto;margin-top:10px}
footer{text-align:center;color:var(--mu);font-size:11px;padding:24px 0;border-top:1px solid var(--bd);margin-top:8px}
@media print{body{background:#fff;color:#000}.card{break-inside:avoid}}
"""

_RISK_CLS = {'HIGH': 'fail', 'MEDIUM': 'warn', 'LOW': 'pass'}


def html_report(path, msg, sender, auth, hops, links, atts, ms, iocs):
    fname = os.path.basename(path)
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    spf_r = auth['spf']['result']
    dkim_r = auth['dkim']['result']
    dmar_r = auth['dmarc']['result']

    # Risk scoring - weighted indicators.
    # Only score REAL signals, not the mere presence of URLs or attachments.
    # Strong = high-confidence phishing tell. Moderate = meaningful but
    # ambiguous. Weak = low-grade signal worth flagging.
    indicators = []

    # Strong signals (3 pts each)
    if dmar_r == 'fail':
        indicators.append((3, 'DMARC fail'))
    if any(a['level'] == 'HIGH' for a in atts):
        indicators.append((3, 'High-risk attachment (executable/macro)'))
    if any(l['mismatch'] for l in links):
        indicators.append((3, 'URL display/destination mismatch'))
    cat = ''
    if ms and 'forefront' in ms:
        cat = ms['forefront'].get('CAT', '').upper()
    if cat in ('PHSH', 'HPHSH', 'HPHISH', 'SPOOF', 'MALW', 'UIMP', 'DIMP', 'GIMP'):
        indicators.append((3, 'Gateway category: ' + cat))
    try:
        scl_val = int(ms.get('SCL', '') if ms else '')
        if scl_val >= 9:
            indicators.append((3, 'SCL {} (high confidence spam)'.format(scl_val)))
        elif scl_val >= 5:
            indicators.append((2, 'SCL {} (spam)'.format(scl_val)))
    except (ValueError, TypeError):
        pass

    # Moderate signals (2 pts each)
    if sender['mismatches']:
        n = len(sender['mismatches'])
        indicators.append((2, '{} sender-domain mismatch(es)'.format(n)))
    if spf_r in ('fail', 'softfail', 'hardfail'):
        indicators.append((2, 'SPF ' + spf_r))
    if dkim_r in ('fail', 'hardfail'):
        indicators.append((2, 'DKIM ' + dkim_r))

    # Weak signals (1 pt each)
    if any(a['level'] == 'MEDIUM' for a in atts):
        indicators.append((1, 'Suspicious attachment extension'))

    sc = sum(w for w, _ in indicators)
    if sc >= 5:
        risk = 'HIGH'
    elif sc >= 2:
        risk = 'MEDIUM'
    else:
        risk = 'LOW'
    risk_icon = {'HIGH': '[!!]', 'MEDIUM': '[!]', 'LOW': '[ok]'}[risk]

    # Verdict cards
    verdicts = []
    if sender['mismatches']:
        verdicts.append(('yes', 'Sender Mismatch', '{} domain(s) do not share registered domain with From'.format(len(sender['mismatches']))))
    elif sender['subdomain_matches']:
        verdicts.append(('maybe', 'Sender TLD Match', 'Related-domain alignment (e.g. amazon.co.uk vs bounces.amazon.co.uk) - typical for legitimate bulk mail'))
    else:
        verdicts.append(('no', 'Sender Exact Match', 'All sender-identity domains align exactly'))

    if dmar_r == 'fail':
        verdicts.append(('yes', 'DMARC Fail', 'Strong spoofing / impersonation indicator'))
    elif dmar_r == 'pass':
        verdicts.append(('no', 'DMARC Pass', 'Visible From domain is authenticated'))
    else:
        verdicts.append(('maybe', 'DMARC Unknown', 'Could not determine DMARC result'))

    if any(a['level'] == 'HIGH' for a in atts):
        verdicts.append(('yes', 'High-Risk Attachment', 'Executable or macro-enabled file'))
    elif atts:
        verdicts.append(('maybe', 'Attachments Present', 'Review attachment metadata'))
    else:
        verdicts.append(('no', 'No Attachments', 'No attachments found'))

    if any(l['mismatch'] for l in links):
        verdicts.append(('yes', 'URL Mismatch', 'Displayed domain != actual link destination'))
    elif links:
        verdicts.append(('maybe', 'URLs Present', 'Review all links in context'))
    else:
        verdicts.append(('no', 'No URLs', 'No hyperlinks found in body'))

    # IOC block
    ioc_text = ''
    if iocs['domains']:
        ioc_text += 'DOMAINS\n'
        for d in iocs['domains']:
            ioc_text += '  ' + (defang(d) if '.' in d else d) + '\n'
        ioc_text += '\n'
    if iocs['ips']:
        ioc_text += 'IP ADDRESSES\n'
        for i in iocs['ips']:
            ioc_text += '  ' + defang_ip(i) + '\n'
        ioc_text += '\n'
    if iocs['emails']:
        ioc_text += 'EMAIL ADDRESSES\n'
        for e in iocs['emails']:
            ioc_text += '  ' + defang_email(e) + '\n'
        ioc_text += '\n'
    if iocs['urls']:
        ioc_text += 'URLS (DEFANGED)\n'
        for u in iocs['urls']:
            ioc_text += '  ' + defang(u) + '\n'
        ioc_text += '\n'
    if iocs['hashes']:
        ioc_text += 'FILE HASHES\n'
        for h in iocs['hashes']:
            ioc_text += '  ' + h['filename'] + '\n'
            ioc_text += '    SHA256: ' + h['sha256'] + '\n'
            ioc_text += '    MD5:    ' + h['md5'] + '\n'

    raw_hdrs = '\n'.join('{}: {}'.format(k, v) for k, v in msg.items())

    subj = _decode_hdr(msg.get('Subject', '(no subject)'))
    to = _decode_hdr(msg.get('To', ''))
    date = msg.get('Date', '')
    msgid = msg.get('Message-ID', '')

    # Notes
    spf_note = ''
    if spf_r == 'pass' and sender.get('spf_domain') and sender.get('from_domain'):
        if sender['spf_domain'] != sender['from_domain']:
            spf_note = 'Passed for envelope sender only - not visible From'
    dkim_note = ''
    if dkim_r == 'pass' and auth['dkim'].get('domain') and sender.get('from_domain'):
        if auth['dkim']['domain'] != sender['from_domain']:
            dkim_note = 'Signed by a domain other than visible From'
    dmar_note = ''
    if dmar_r == 'fail':
        dmar_note = 'Visible From not authenticated. Action: ' + auth['dmarc'].get('action', 'none')

    H = '<!DOCTYPE html><html lang="en">\n'
    H += '<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n'
    H += '<title>Phishing Analysis - {}</title><style>{}</style></head>\n'.format(esc(fname), _CSS)
    H += '<body><div class="wrap">\n\n'

    H += '<div class="card">\n'
    H += '  <div class="card-hd">EML Phishing Analysis Report</div>\n'
    H += '  <div class="card-bd">\n'
    H += '    <p class="mu" style="font-size:12px;margin-bottom:14px">Generated {} | File: <code>{}</code></p>\n'.format(esc(ts), esc(fname))
    H += '    <div class="meta">\n'
    H += '      <div class="mbox"><div class="ml">Subject</div><div class="mv">{}</div></div>\n'.format(esc(subj))
    H += '      <div class="mbox"><div class="ml">From</div><div class="mv">{}</div></div>\n'.format(esc(sender['from_addr']))
    H += '      <div class="mbox"><div class="ml">To</div><div class="mv">{}</div></div>\n'.format(esc(to))
    H += '      <div class="mbox"><div class="ml">Date</div><div class="mv">{}</div></div>\n'.format(esc(date))
    H += '      <div class="mbox"><div class="ml">Message-ID</div><div class="mv" style="font-size:11px">{}</div></div>\n'.format(esc(msgid))
    H += '      <div class="mbox"><div class="ml">Auth Summary</div><div class="mv">{} SPF &nbsp; {} DKIM &nbsp; {} DMARC</div></div>\n'.format(badge(spf_r), badge(dkim_r), badge(dmar_r))
    H += '    </div>\n  </div>\n</div>\n\n'

    H += '<div class="banner {}">{} Overall Risk: <strong>{}</strong> &nbsp;|&nbsp; {} indicator(s) detected &nbsp;|&nbsp; score: {}</div>\n'.format(risk, risk_icon, risk, len(indicators), sc)
    if indicators:
        H += '<div class="card" style="margin-top:-8px">\n'
        H += '  <div class="card-bd" style="padding:10px 18px">\n'
        H += '    <p style="font-size:10px;color:var(--mu);text-transform:uppercase;letter-spacing:.6px;margin-bottom:6px;font-weight:700">Contributing Factors</p>\n'
        H += '    <ul style="margin-left:18px;font-size:12px;color:var(--tx);line-height:1.7">\n'
        for w, desc in indicators:
            H += '      <li>{} <span style="color:var(--mu);font-size:11px">(+{})</span></li>\n'.format(esc(desc), w)
        H += '    </ul>\n'
        H += '  </div>\n</div>\n\n'
    else:
        H += '\n'

    H += '<div class="card">\n'
    H += '  <div class="card-hd">Analyst Verdict Helper</div>\n'
    H += '  <div class="card-bd"><div class="verdict">\n'
    for cls, title, desc in verdicts:
        H += '    <div class="vc {}"><div class="vt">{}</div><div class="vd">{}</div></div>\n'.format(cls, esc(title), esc(desc))
    H += '  </div></div>\n</div>\n\n'

    H += '<div class="card">\n'
    H += '  <div class="card-hd">Sender Identity</div>\n'
    H += '  <div class="card-bd">\n'
    H += '    <div class="frow"><span class="fk">Visible From / P2</span><span class="fv">{} &lt;{}&gt;</span></div>\n'.format(esc(sender['display_name']), esc(sender['from_addr']))
    H += '    <div class="frow"><span class="fk">Envelope Sender / P1</span><span class="fv">{}</span></div>\n'.format(esc(sender['return_path'] or '-'))
    H += '    <div class="frow"><span class="fk">Reply-To</span><span class="fv">{}</span></div>\n'.format(esc(sender['reply_to'] or '-'))
    H += '    <div class="frow"><span class="fk">DKIM Signing Domain</span><span class="fv">{}</span></div>\n'.format(esc(sender['dkim_domain'] or '-'))
    H += '    <div class="frow"><span class="fk">SPF smtp.mailfrom</span><span class="fv">{}</span></div>\n'.format(esc(sender['spf_domain'] or '-'))
    if sender['mismatches']:
        H += '    <div class="alert"><b>Domain Mismatch Detected</b><ul>'
        for m in sender['mismatches']:
            H += '<li>{}</li>'.format(esc(m))
        H += '</ul></div>\n'
    if sender['subdomain_matches']:
        H += '    <div class="alert" style="background:rgba(227,179,65,.07);border-color:rgba(227,179,65,.3);color:#e3b341"><b>Registered-Domain Match (Subdomain)</b><ul>'
        for m in sender['subdomain_matches']:
            H += '<li>{}</li>'.format(esc(m))
        H += '</ul></div>\n'
    H += '  </div>\n</div>\n\n'

    H += '<div class="card">\n'
    H += '  <div class="card-hd">Email Authentication (SPF / DKIM / DMARC)</div>\n'
    H += '  <div class="card-bd">\n'
    H += '  <table><thead><tr><th>Check</th><th>Result</th><th>Domain</th><th>Analyst Note</th></tr></thead><tbody>\n'
    H += '    <tr><td>SPF</td><td>{}</td><td>{}</td><td>{}</td></tr>\n'.format(badge(spf_r), esc(auth['spf'].get('domain', '-')), esc(spf_note))
    H += '    <tr><td>DKIM</td><td>{}</td><td>{}</td><td>{}</td></tr>\n'.format(badge(dkim_r), esc(auth['dkim'].get('domain', '-')), esc(dkim_note))
    H += '    <tr><td>DMARC</td><td>{}</td><td>{}</td><td>{}</td></tr>\n'.format(badge(dmar_r), esc(auth['dmarc'].get('domain', '-')), esc(dmar_note))
    H += '  </tbody></table></div>\n</div>\n\n'

    H += '<div class="card">\n'
    H += '  <div class="card-hd">Email Routing - {} Received Hop(s)</div>\n'.format(len(hops))
    H += '  <div class="card-bd">\n'
    H += '  <p class="mu" style="font-size:12px;margin-bottom:12px">Hop 1 = likely sending origin (least trusted). Higher hops added by your own mail infrastructure.</p>\n'
    for h in hops:
        if h['index'] == 1:
            hop_title = 'Origin Server'
        else:
            hop_title = 'Relay {}'.format(h['index'])
        if h['tls']:
            tls_badge = badge('TLS', 'pass')
        else:
            tls_badge = badge('No TLS', 'warn')
        if h['sending_ips']:
            send_ips = ', '.join(h['sending_ips'])
        else:
            send_ips = '-'
        if h['receiving_ips']:
            recv_ips = ', '.join(h['receiving_ips'])
        else:
            recv_ips = '-'
        H += '  <div class="hop">\n'
        if h['timestamp']:
            H += '    <div class="hop-time">{}</div>\n'.format(esc(h['timestamp']))
        H += '    <div class="hop-hd"><div class="hop-n">{}</div>\n'.format(h['index'])
        H += '    <span class="hop-t">{}</span>{}</div>\n'.format(hop_title, tls_badge)
        # Sender section
        H += '    <div class="hop-section">\n'
        H += '      <div class="hop-section-label">Sender</div>\n'
        H += '      <div class="hg">\n'
        H += '        <span class="hk">Host</span><span class="hv">{}</span>\n'.format(esc(h['sending_host'] or '-'))
        H += '        <span class="hk">IP(s)</span><span class="hv">{}</span>\n'.format(esc(send_ips))
        if h['helo']:
            H += '        <span class="hk">HELO/EHLO</span><span class="hv">{}</span>\n'.format(esc(h['helo']))
        H += '      </div>\n    </div>\n'
        # Arrow
        H += '    <div class="hop-arrow">&darr;</div>\n'
        # Receiver section
        H += '    <div class="hop-section">\n'
        H += '      <div class="hop-section-label">Receiver</div>\n'
        H += '      <div class="hg">\n'
        H += '        <span class="hk">Host</span><span class="hv">{}</span>\n'.format(esc(h['receiving_host'] or '-'))
        H += '        <span class="hk">IP(s)</span><span class="hv">{}</span>\n'.format(esc(recv_ips))
        H += '      </div>\n    </div>\n'
        H += '  </div>\n'
    H += '  </div>\n</div>\n\n'

    if ms:
        H += '<div class="card">\n  <div class="card-hd">Security Gateway Verdicts</div>\n  <div class="card-bd">\n'
        score_fields = []
        for f in ('SCL', 'PCL', 'BCL'):
            if f in ms:
                # Use the right meaning lookup table for each field
                meaning = MS_BCL.get(ms[f], '') if f == 'BCL' else MS_SCL.get(ms[f], '')
                score_fields.append((f, ms[f], meaning))
        if score_fields:
            H += '<table><thead><tr><th>Field</th><th>Value</th><th>Meaning</th></tr></thead><tbody>'
            for f, v, meaning in score_fields:
                H += '<tr><td>{}</td><td>{}</td><td>{}</td></tr>'.format(f, esc(v), esc(meaning))
            H += '</tbody></table><br>'
        if 'AuthAs' in ms:
            H += '<div class="frow"><span class="fk">Auth-As</span><span class="fv">{}</span></div>\n'.format(esc(ms['AuthAs']))
        if 'X-Mailer' in ms:
            H += '<div class="frow"><span class="fk">X-Mailer</span><span class="fv">{}</span></div>\n'.format(esc(ms['X-Mailer']))
        if 'X-Report-Abuse-To' in ms:
            H += '<div class="frow"><span class="fk">Report-Abuse-To</span><span class="fv">{}</span></div>\n'.format(esc(ms['X-Report-Abuse-To']))
        # Originating-IP claim headers - cross-reference against Received hop IPs
        ip_claim_headers = [
            ('X-Originating-IP', 'X-Originating-IP'),
            ('X-Sender-IP', 'X-Sender-IP'),
            ('X-Mailgun-Sending-Ip', 'X-Mailgun-Sending-Ip'),
            ('X-Source-IP', 'X-Source-IP'),
            ('X-Originator-IP', 'X-Originator-IP'),
        ]
        ip_claims = [(label, ms[key]) for label, key in ip_claim_headers if key in ms]
        if ip_claims:
            H += '<br><p style="font-weight:600;margin-bottom:8px;font-size:13px">Originating-IP Header Claims</p>'
            H += '<p style="font-size:11px;color:var(--mu);margin-bottom:8px">Cross-reference these against the Sender IPs shown in the Email Routing section above.</p>'
            H += '<table><thead><tr><th>Header</th><th>Claimed Value</th></tr></thead><tbody>'
            for label, val in ip_claims:
                H += '<tr><td>{}</td><td><span class="hv">{}</span></td></tr>'.format(esc(label), esc(val))
            H += '</tbody></table>'
        ff = ms.get('forefront', {})
        key_ff = {k: ff[k] for k in ('CIP', 'CTRY', 'SFV', 'CAT', 'IPV', 'H', 'PTR') if k in ff}
        if key_ff:
            H += '<br><p style="font-weight:600;margin-bottom:8px;font-size:13px">Forefront Antispam (key fields)</p>'
            H += '<table><thead><tr><th>Field</th><th>Value</th><th>Meaning</th></tr></thead><tbody>'
            for k, v in key_ff.items():
                if k == 'CAT':
                    meaning = MS_CAT.get(v, '')
                else:
                    meaning = ''
                H += '<tr><td>{}</td><td>{}</td><td>{}</td></tr>'.format(esc(k), esc(v), esc(meaning))
            H += '</tbody></table>'
        gs = ms.get('X-Gm-Spam', '')
        gp = ms.get('X-Gm-Phishy', '')
        if gs or gp:
            H += '<br><p style="font-weight:600;margin-bottom:8px;font-size:13px">Google Verdicts</p>'
            H += '<table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>'
            if gs:
                H += '<tr><td>X-Gm-Spam</td><td>{}</td></tr>'.format(esc(gs))
            if gp:
                H += '<tr><td>X-Gm-Phishy</td><td>{}</td></tr>'.format(esc(gp))
            H += '</tbody></table>'
        H += '  </div>\n</div>\n\n'

    H += '<div class="card">\n  <div class="card-hd">URLs Found - {}</div>\n  <div class="card-bd">\n'.format(len(links))
    if links:
        H += '<table><thead><tr><th>Visible Text</th><th>Defanged URL</th><th>Domain</th><th>Flag</th></tr></thead><tbody>'
        for l in links[:150]:
            if l['mismatch']:
                rs = ' style="background:rgba(248,81,73,.05)"'
                flag_text = 'Visible/href mismatch'
            else:
                rs = ''
                flag_text = ''
            H += '<tr{}><td>{}</td><td><span class="df">{}</span></td><td>{}</td><td>{}</td></tr>'.format(rs, esc(l['visible']), esc(l['defanged']), esc(l['domain']), esc(flag_text))
        if len(links) > 150:
            H += '<tr><td colspan="4" class="mu">... and {} more</td></tr>'.format(len(links) - 150)
        H += '</tbody></table>'
    else:
        H += '<p class="mu" style="font-style:italic">No URLs found in message body.</p>'
    H += '\n  </div>\n</div>\n\n'

    H += '<div class="card">\n  <div class="card-hd">Attachments - {} (metadata only, payloads not extracted)</div>\n  <div class="card-bd">\n'.format(len(atts))
    if atts:
        for a in atts:
            level_cls = _RISK_CLS.get(a['level'], 'unknown')
            H += '  <div class="hop">\n'
            H += '    <div class="hop-hd"><span style="font-size:18px">[file]</span>\n'
            H += '    <span class="hop-t">{}</span>\n'.format(esc(a['filename']))
            H += '    <span class="badge {}">{}</span></div>\n'.format(level_cls, a['level'])
            H += '    <div class="hg">\n'
            H += '      <span class="hk">Content-Type</span><span class="hv">{}</span>\n'.format(esc(a['content_type']))
            H += '      <span class="hk">Size</span><span class="hv">{}</span>\n'.format(esc(a['size_human']))
            H += '      <span class="hk">SHA-256</span><span class="hv">{}</span>\n'.format(esc(a['sha256']))
            H += '      <span class="hk">MD5</span><span class="hv">{}</span>\n'.format(esc(a['md5']))
            H += '      <span class="hk">Disposition</span><span class="hv">{}</span>\n'.format(esc(a['disposition']))
            if a['double_ext']:
                de_text = 'Yes (suspicious)'
            else:
                de_text = 'No'
            H += '      <span class="hk">Double Extension</span><span class="hv">{}</span>\n'.format(de_text)
            H += '      <span class="hk">Extracted</span><span class="hv">No (metadata only)</span>\n'
            H += '    </div>\n'
            if a['risks']:
                H += '    <div class="alert"><b>Risk Notes</b><ul>'
                for r in a['risks']:
                    H += '<li>{}</li>'.format(esc(r))
                H += '</ul></div>\n'
            H += '  </div>\n'
    else:
        H += '<p class="mu" style="font-style:italic">No attachments found.</p>'
    H += '  </div>\n</div>\n\n'

    H += '<div class="card">\n'
    H += '  <div class="card-hd">Indicators of Compromise (IOCs)</div>\n'
    H += '  <div class="card-bd"><pre class="ioc">{}</pre></div>\n'.format(esc(ioc_text.strip()))
    H += '</div>\n\n'

    H += '<div class="card">\n'
    H += '  <div class="card-hd">Raw Headers</div>\n'
    H += '  <div class="card-bd">\n'
    H += '    <details><summary>Click to expand ({} headers)</summary>\n'.format(len(list(msg.keys())))
    H += '    <pre class="raw">{}</pre></details>\n'.format(esc(raw_hdrs))
    H += '  </div>\n</div>\n\n'

    H += '<footer>EML Phishing Analyser | {} | {}<br>\n'.format(esc(ts), esc(fname))
    H += '<span style="color:#f85149">Analyst use only. Do not open attachments or visit defanged URLs.</span></footer>\n'
    H += '</div></body></html>'

    return H


# ============================================================================
# TERMINAL SUMMARY
# ============================================================================

def print_summary(sender, auth, hops, links, atts, iocs):
    SEP = '-' * 58
    print('\n' + SEP)
    print('  EML PHISHING ANALYSER - QUICK SUMMARY')
    print(SEP)

    print('\nSENDER')
    print('  From:        ' + (sender['from_addr'] or '-'))
    print('  Return-Path: ' + (sender['return_path'] or '-'))
    print('  Reply-To:    ' + (sender['reply_to'] or '-'))
    print('  DKIM domain: ' + (sender['dkim_domain'] or '-'))
    for m in sender['mismatches']:
        print('  [!] ' + m)
    for m in sender['subdomain_matches']:
        print('  [i] ' + m)

    print('\nAUTHENTICATION')
    print('  SPF:   ' + auth['spf']['result'].upper())
    print('  DKIM:  ' + auth['dkim']['result'].upper())
    print('  DMARC: ' + auth['dmarc']['result'].upper())

    if len(hops) == 1:
        hop_word = 'hop'
    else:
        hop_word = 'hops'
    print('\nROUTING  ({} {})'.format(len(hops), hop_word))
    for h in hops[:5]:
        if h['sending_ips']:
            ips = ' [' + ', '.join(h['sending_ips']) + ']'
        else:
            ips = ''
        if h['tls']:
            tls = ' [TLS]'
        else:
            tls = ' [NO TLS]'
        print('  Hop {}: {}{}{}'.format(h['index'], h['sending_host'] or '?', ips, tls))
    if len(hops) > 5:
        print('  ... and {} more'.format(len(hops) - 5))

    print('\nURLs  ({} found)'.format(len(links)))
    for l in links[:5]:
        print('  ' + l['defanged'])
    if len(links) > 5:
        print('  ... and {} more'.format(len(links) - 5))

    print('\nATTACHMENTS  ({} found, metadata only)'.format(len(atts)))
    for a in atts:
        print('  [{:6}]  {}  ({})'.format(a['level'], a['filename'], a['size_human']))
        print('           SHA256: ' + a['sha256'])

    print('\nIOCs SUMMARY')
    print('  Domains: {}  IPs: {}  URLs: {}  Emails: {}  Hashes: {}'.format(
        len(iocs['domains']), len(iocs['ips']), len(iocs['urls']),
        len(iocs['emails']), len(iocs['hashes'])))
    print('\n' + SEP + '\n')


# ============================================================================
# MAIN
# ============================================================================

def main():
    ap = argparse.ArgumentParser(
        description='EML Phishing Analyser - SOC/IR Triage Utility',
        epilog='Example: python eml_analyser.py suspicious.eml  (use --no-open to suppress browser launch)'
    )
    ap.add_argument('eml', help='.eml file to analyse')
    ap.add_argument('--html', metavar='FILE', help='HTML output path (default: <eml>_analysis.html)')
    ap.add_argument('--json', metavar='FILE', help='JSON IOC output path')
    ap.add_argument('--no-open', dest='open', action='store_false', help='Do NOT auto-open the HTML report in the browser (default is to open)')
    ap.add_argument('-q', '--quiet', action='store_true', help='Suppress terminal summary')
    args = ap.parse_args()

    if not os.path.isfile(args.eml):
        sys.exit('[!] File not found: ' + args.eml)
    if not _BS4:
        print('[!] beautifulsoup4 not installed - using regex fallback.')
        print('    Run: pip install beautifulsoup4\n')

    print('[*] Analysing: ' + args.eml)
    try:
        msg = parse_eml(args.eml)
    except Exception as ex:
        sys.exit('[!] Parse error: ' + str(ex))

    plain, html_body = get_bodies(msg)
    sender = analyse_sender(msg)
    auth = parse_auth(msg)
    hops = parse_hops(msg)
    ms = parse_ms_headers(msg)
    links = extract_links(html_body, plain)
    atts = analyse_attachments(msg)
    iocs = make_iocs(sender, hops, links, atts, msg)

    if not args.quiet:
        print_summary(sender, auth, hops, links, atts, iocs)

    html_path = args.html or (os.path.splitext(args.eml)[0] + '_analysis.html')
    with open(html_path, 'w', encoding='utf-8') as f:
        f.write(html_report(args.eml, msg, sender, auth, hops, links, atts, ms, iocs))
    print('[+] HTML report: ' + html_path)

    if args.json:
        with open(args.json, 'w', encoding='utf-8') as f:
            json.dump({
                'file': args.eml,
                'analysed_at': datetime.now().isoformat(),
                'sender': sender,
                'authentication': auth,
                'hops': hops,
                'links': links,
                'attachments': atts,
                'iocs': iocs,
            }, f, indent=2, default=str)
        print('[+] JSON report:  ' + args.json)

    if args.open:
        abspath = os.path.abspath(html_path)
        try:
            if os.name == 'nt':
                # Windows: os.startfile is the most reliable way to launch
                # the default browser for an .html file
                os.startfile(abspath)
            else:
                # macOS/Linux: build a proper file:// URI via pathlib
                import pathlib
                webbrowser.open(pathlib.Path(abspath).as_uri())
            print('[+] Opened in browser.')
        except Exception as ex:
            print('[!] Could not auto-open browser: ' + str(ex))
            print('    Open this file manually: ' + abspath)


if __name__ == '__main__':
    main()
