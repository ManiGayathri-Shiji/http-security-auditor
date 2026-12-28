# HTTP Security Header & TLS Configuration Auditor

A modular, production-quality Python CLI tool that performs **passive** security configuration audits of websites — evaluating HTTP security headers, cookie security attributes, redirect behavior, HTTPS enforcement, and TLS certificates — with SSRF protection, strict cookie value redaction, configurable weighted scoring, and Terminal, JSON, and self-contained HTML reports.

> **Authorized Use Only:** This tool performs passive configuration checks only. Use it solely against systems you own or have explicit written permission to assess. A high security score does **not** guarantee that a website is free of vulnerabilities.

---

## 1. Project Overview

Modern web applications rely on layered browser and transport security controls to mitigate clickjacking, MIME-type sniffing, Cross-Site Scripting (XSS), session hijacking, SSL stripping, and cross-origin data leaks. **HTTP Security Header & TLS Configuration Auditor** automates the inspection of those controls from the command line, explains the security risk of each weakness, classifies severity consistently, and produces actionable remediation guidance for developers and security engineers.

## 2. Objectives

- Evaluate a target URL's HTTP security posture passively without intrusive scanning or exploitation.
- Demonstrate secure Python tool engineering (SSRF prevention, strict TLS verification, safe HTML escaping, terminal escape stripping, and cookie value redaction).
- Provide clear, context-aware severity ratings instead of blindly marking every missing header as critical.
- Output readable terminal summaries, machine-readable JSON reports, and standalone responsive HTML reports.
- Maintain a clean, testable codebase validated by automated `pytest` unit and local-server integration tests.

## 3. Key Features

- **URL Validation & SSRF Guard** — Normalizes URLs, restricts schemes to `http`/`https`, rejects embedded credentials and control characters, resolves DNS A/AAAA records, unwraps IPv4-mapped IPv6 addresses, and blocks private, loopback, link-local, CGNAT (`100.64.0.0/10`), multicast, reserved, unspecified, and cloud metadata endpoints by default.
- **Redirect Chain Inspection** — Follows redirects manually (`allow_redirects=False`, `trust_env=False`), validates every hop against SSRF rules before connecting, detects redirect loops, enforces max hop limits, flags HTTPS→HTTP downgrades, and checks HTTP→HTTPS enforcement (including a passive port-80 probe for HTTPS targets on default port 443).
- **Context-Aware Header Analysis** — Evaluates all 9 core HTTP security headers while accounting for `Content-Type` (HTML vs non-HTML API), HTTPS vs HTTP, CSP `frame-ancestors` vs `X-Frame-Options`, and nonces/hashes/`'strict-dynamic'` alongside `'unsafe-inline'`.
- **Cookie Security Analysis** — Parses raw `Set-Cookie` headers directly (preserving duplicates), checks `Secure`, `HttpOnly`, `SameSite`, expiration/lifetime, `Domain`/`Path` scope, and `__Host-`/`__Secure-` prefixes, and **immediately discards actual cookie values** (`[REDACTED]`).
- **Strict TLS Certificate Analysis** — Uses Python's standard `ssl` and `socket` libraries with `CERT_REQUIRED`, `check_hostname=True`, and `TLSv1_2` minimum (never disabled). Connects to the validated IP to resist DNS rebinding while passing `server_hostname` for SNI/hostname verification.
- **Configurable Weighted Scoring Engine** — Calculates a 0–100 score using category caps and `dedup_key` deduplication so related findings are not double-counted.
- **Three Report Formats** — Readable terminal output (with ANSI control-sequence sanitization), structured JSON, and offline self-contained HTML+CSS (with full HTML escaping and a restrictive CSP meta header).

## 4. Technologies Used

| Technology | Purpose |
| :--- | :--- |
| Python 3.11+ | Core runtime, type annotations, dataclasses, enums |
| `requests` | Passive HTTP requests (`stream=True`, `allow_redirects=False`, `trust_env=False`) |
| `ssl` & `socket` (stdlib) | Verified TLS handshakes, certificate parsing, DNS resolution |
| `ipaddress` (stdlib) | Private/reserved/loopback/IPv4-mapped IPv6 SSRF filtering |
| `argparse` & `logging` (stdlib) | CLI interface and diagnostic execution logging |
| `json`, `html` (stdlib) | Structured JSON serialization and XSS-safe HTML escaping |
| `pytest` | Automated unit and controlled local-server integration testing |

External runtime dependencies are intentionally minimal (`requests` only; `pytest` for testing).

## 5. Project Architecture

```text
http-security-auditor/
├── auditor.py                  # CLI entrypoint and audit orchestration
├── requirements.txt            # Minimal runtime & test dependencies
├── pytest.ini                  # Pytest configuration
├── README.md                   # Project documentation
├── LICENSE                     # MIT License
├── .gitignore                  # Git ignore rules
├── modules/
│   ├── __init__.py
│   ├── models.py               # Shared dataclasses, enums, JSON serialization
│   ├── url_validator.py        # URL normalization, DNS resolution & SSRF guard
│   ├── http_analyzer.py        # Hardened Requests session & header capture
│   ├── redirect_analyzer.py    # Manual redirect hopping, loop & HTTP->HTTPS checks
│   ├── headers.py              # Context-aware analyzer for 9 security headers
│   ├── cookies.py              # Raw Set-Cookie analysis with value redaction
│   ├── tls_analyzer.py         # Verified stdlib ssl/socket certificate inspector
│   ├── scoring.py              # Configurable weighted scoring & deduplication
│   └── report_generator.py     # Terminal, JSON, and standalone HTML renderers
├── reports/
│   ├── .gitkeep
│   ├── sample_scan_report.json # Sample JSON output from a controlled local scan
│   └── sample_scan_report.html # Sample HTML output from a controlled local scan
├── screenshots/
│   └── .gitkeep
├── tests/
│   ├── __init__.py
│   ├── test_url_validator.py
│   ├── test_headers.py
│   ├── test_cookies.py
│   ├── test_tls.py
│   ├── test_redirects.py
│   ├── test_scoring.py
│   ├── test_report_generator.py
│   └── test_cli_integration.py
└── docs/
    ├── architecture.md         # Execution flow & security design decisions
    ├── security_checks.md      # Detailed check logic & severity criteria
    └── limitations.md          # Scope boundaries & known limitations
```

See [docs/architecture.md](docs/architecture.md) for a Mermaid execution diagram and security design notes.

## 6. Installation

Requires **Python 3.11+**.

### Linux / macOS

```bash
git clone https://github.com/ManiGayathri-Shiji/http-security-auditor
cd http-security-auditor
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Windows (PowerShell)

```powershell
git clone https://github.com/ManiGayathri-Shiji/http-security-auditor
cd http-security-auditor
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## 7. Usage Examples

Basic terminal scan:

```bash
python auditor.py https://example.com
```

Generate a JSON report (`reports/scan_report.json`):

```bash
python auditor.py https://example.com --format json
```

Generate a standalone HTML report (`reports/scan_report.html`):

```bash
python auditor.py https://example.com --format html
```

Generate terminal, JSON, and HTML reports together:

```bash
python auditor.py https://example.com --format all --output reports/
```

Custom timeout (seconds):

```bash
python auditor.py https://example.com --timeout 15
```

Verbose diagnostic logging:

```bash
python auditor.py https://example.com --verbose
```

Custom output directory:

```bash
python auditor.py https://example.com --output reports/
```

Show help:

```bash
python auditor.py --help
```

> **Note:** Private/loopback targets (such as `http://127.0.0.1`) are blocked by default with exit code `2`. For authorized local lab testing only, you may opt in explicitly with `--allow-private`.

## 8. CLI Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `url` | *(required)* | Target website URL to audit (e.g., `https://example.com`). |
| `--format {terminal,json,html,all}` | `terminal` | Report output format. |
| `--output DIR` | `reports` | Output directory for JSON/HTML reports. |
| `--filename NAME` | `scan_report` | Base filename (without extension) for saved reports. |
| `--timeout SECONDS` | `10` | Per-request timeout in seconds (`0 < t <= 120`). |
| `--max-redirects N` | `10` | Maximum redirect hops to follow (`0 <= n <= 30`). |
| `--verbose` | `False` | Enable verbose debug logging. |
| `--no-color` | `False` | Disable ANSI colors in terminal output. |
| `--allow-private` | `False` | Opt-in to allow private/loopback/internal IPs (local lab testing only). |
| `--version` | — | Display tool version and exit. |
| `-h`, `--help` | — | Show help message and exit. |

**Exit Codes:** `0` = scan completed, `1` = connection/TLS/timeout failure during scan, `2` = invalid CLI arguments, malformed URL, or SSRF-blocked target.

## 9. Sample Terminal Output

Captured verbatim from a controlled local test server run (`--allow-private --format all --output reports --filename sample_scan_report --timeout 15 --no-color`):

```text
==============================================================================
  HTTP Security Header & TLS Configuration Auditor (v1.0.0)
==============================================================================
  Target URL      : http://127.0.0.1:57489/
  Final URL       : http://127.0.0.1:57489/app
  Scan Timestamp  : 2026-12-28T02:04:21+00:00
  Duration        : 0.02s
  Resolved IP(s)  : 127.0.0.1
  HTTP Status     : 200 OK
  HTTPS Status    : Not Enabled (Plaintext HTTP)
  Content-Type    : text/html; charset=utf-8
  WARNING         : --allow-private enabled (local lab mode)

------------------------------------------------------------------------------
  SECURITY SCORE  : 51/100 (Needs Improvement)
  Severity Summary: Critical: 0 | High: 2 | Medium: 2 | Low: 4 | Informational: 7
  Category Penalty: TLS & HTTPS Enforcement=15/35, HTTP Security Headers=14/35, Cookie Security=20/20, Redirects & Transport=0/10

[ Redirect & HTTPS Enforcement ]
------------------------------------------------------------------------------
  Redirect Count  : 1
  HTTP -> HTTPS   : Not enforced (remained on plaintext HTTP)
    1. [301] http://127.0.0.1:57489/ -> /app
    2. [200] http://127.0.0.1:57489/app

[ HTTP Security Headers ]
------------------------------------------------------------------------------
  Header                         Status          Severity       Summary
  ------------------------------ --------------- -------------- ---------------
  Strict-Transport-Security      Not Applicable  Informational  Not applicable over plaintext HTTP (browsers ignore HSTS ...
  Content-Security-Policy        Weak            Medium         Present with weaknesses: CSP Allows 'unsafe-inline' Scrip...
  X-Frame-Options                Pass            -              Properly configured (SAMEORIGIN).
  X-Content-Type-Options         Pass            -              Properly configured (nosniff).
  Referrer-Policy                Pass            -              Properly configured (effective policy: strict-origin-when...
  Permissions-Policy             Missing         Low            Missing; sensitive browser features are not explicitly re...
  Cross-Origin-Opener-Policy     Informational   Informational  Not set (optional hardening; verify OAuth/popup flows bef...
  Cross-Origin-Resource-Policy   Informational   Informational  Not set (optional defense-in-depth against cross-origin r...
  Cross-Origin-Embedder-Policy   Informational   Informational  Not set (optional; only required for cross-origin isolati...

[ Cookie Security Assessment ]
------------------------------------------------------------------------------
  Cookie Name              Secure  HttpOnly  SameSite   Status     Issues
  ------------------------ ------- --------- ---------- ---------- --------------
  sessionid                No      Yes       Lax        Weak       Missing Secure flag
  prefs                    No      No        (unset)    Weak       Missing Secure flag; Missing HttpOnly flag; M...
  Note: All cookie values are strictly redacted ([REDACTED]).

[ TLS Certificate Assessment ]
------------------------------------------------------------------------------
  Not applicable (target did not use HTTPS).

[ Key Remediation Recommendations ]
------------------------------------------------------------------------------
  [High] CK-SEC-001 — Cookie 'sessionid' Missing Secure Attribute
      Fix: Add the 'Secure' attribute and serve the site over HTTPS.
  [High] RED-008 — HTTPS Not Enforced on HTTP Endpoint
      Fix: Serve the site exclusively over HTTPS with a valid TLS certificate and configure port 80 to respond with a 301/308 redirect to HTTPS.
  [Medium] CK-SEC-001 — Cookie 'prefs' Missing Secure Attribute
      Fix: Add the 'Secure' attribute and serve the site over HTTPS.
  [Medium] HDR-CSP-006 — CSP Allows 'unsafe-inline' Scripts Without Nonce or Hash
      Fix: Remove 'unsafe-inline' and move inline scripts to external files or protect them with cryptographic nonces/hashes.
  [Low] CK-HTTP-001 — Cookie 'prefs' Missing HttpOnly Attribute
      Fix: Add the 'HttpOnly' attribute unless client-side scripts legitimately need to read this cookie.
  [Low] CK-SS-001 — Cookie 'prefs' Missing SameSite Attribute
      Fix: Explicitly set 'SameSite=Lax' or 'SameSite=Strict'.
  [Low] HDR-CSP-009 — CSP Missing object-src Directive
      Fix: Add "object-src 'none'" to the CSP policy.
  [Low] HDR-PERM-001 — Missing Permissions-Policy Header
      Fix: Add a minimal Permissions-Policy disabling unused APIs, e.g. 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.

==============================================================================
  Disclaimer: This score reflects passive HTTP header, cookie, redirect, and TLS certificate configuration checks only. It does not guarantee that the website is secure.
==============================================================================

JSON report saved to: reports\sample_scan_report.json

HTML report saved to: reports\sample_scan_report.html
```

## 10. Sample JSON Report

Full file: [reports/sample_scan_report.json](reports/sample_scan_report.json). Excerpt:

```json
{
  "schema_version": "1.0",
  "tool": {
    "name": "HTTP Security Header & TLS Configuration Auditor",
    "version": "1.0.0"
  },
  "disclaimer": "Passive configuration assessment only. Perform audits only on systems you own or have explicit written authorization to test. A high score is not a guarantee of overall application security.",
  "scan_metadata": {
    "target_input": "http://127.0.0.1:57489/",
    "normalized_url": "http://127.0.0.1:57489/",
    "final_url": "http://127.0.0.1:57489/app",
    "scan_timestamp": "2026-12-28T02:04:21+00:00",
    "duration_seconds": 0.015,
    "resolved_ips": ["127.0.0.1"],
    "allow_private_enabled": true,
    "warnings": [
      "SSRF private/loopback IP restrictions were disabled via --allow-private (authorized local testing mode)."
    ],
    "error": null
  },
  "score": {
    "score": 51,
    "max_score": 100,
    "rating": "Needs Improvement",
    "category_penalties": {
      "TLS & HTTPS Enforcement": 15,
      "HTTP Security Headers": 14,
      "Cookie Security": 20,
      "Redirects & Transport": 0
    },
    "category_caps": {
      "TLS & HTTPS Enforcement": 35,
      "HTTP Security Headers": 35,
      "Cookie Security": 20,
      "Redirects & Transport": 10
    },
    "total_raw_deduction": 58,
    "total_applied_deduction": 49
  }
}
```

## 11. Sample HTML Report

A complete, responsive, offline HTML report generated by the same run is included at [reports/sample_scan_report.html](reports/sample_scan_report.html). It includes:

- Executive summary with an inline SVG radial score gauge
- Findings distribution bars by severity
- Category penalty table and full score calculation breakdown
- Scan metadata and redirect chain table
- HTTP security header assessment table
- Cookie assessment table (values strictly `[REDACTED]`)
- TLS certificate details card and scope note
- Collapsible findings cards with implication and remediation guidance
- Restrictive `<meta http-equiv="Content-Security-Policy">` header (zero external CDN or JS dependencies)

## 12. Security Scoring Methodology

Scores start at **100** and deduct points based on finding severity while respecting deduplication and category caps (configurable via `ScoringConfig` in `modules/scoring.py`):

- **Severity Deductions:** `Critical = -25`, `High = -15`, `Medium = -8`, `Low = -3`, `Informational = 0`
- **Deduplication:** Related findings sharing a `dedup_key` (e.g., `https_enforcement`, `clickjacking_protection`, `tls_cert_validity`) are counted **only once** at the highest severity.
- **Category Caps (sum = 100):**
  - `TLS & HTTPS Enforcement`: max **35** points
  - `HTTP Security Headers`: max **35** points
  - `Cookie Security`: max **20** points
  - `Redirects & Transport`: max **10** points

| Score Range | Assessment Category |
| :---: | :--- |
| 90–100 | Excellent |
| 75–89 | Good |
| 60–74 | Moderate |
| 40–59 | Needs Improvement |
| 0–39 | Poor |

> **Important:** The score summarizes passive HTTP/TLS configuration findings only and must not be interpreted as a guarantee that the website is secure.

## 13. Severity Classification

Every finding includes `finding_id`, `title`, `severity`, `component`, `observed`, `implication`, and `remediation`:

| Severity | Description |
| :--- | :--- |
| **Critical** | Severe certificate/trust failure such as expired certificate or hostname mismatch. |
| **High** | Significant transport, redirect, or sensitive cookie exposure (e.g., plaintext HTTP without HTTPS redirect, HTTPS→HTTP downgrade, SSRF/unsafe redirect, self-signed cert, missing `Secure` on session cookie). |
| **Medium** | Important missing or weak defense-in-depth control (e.g., missing HSTS/CSP/XFO/XCTO on HTML, `'unsafe-inline'`/`'unsafe-eval'` CSP, redirect loop, cert expiring within 30 days). |
| **Low** | Hardening gap or minor misconfiguration (e.g., short HSTS `max-age`, missing `Referrer-Policy`/`Permissions-Policy`, temporary 302 HTTP→HTTPS redirect, broad cookie `Domain`). |
| **Informational** | Contextual guidance and optional browser isolation controls (e.g., COOP/CORP/COEP, CSRF cookie without `HttpOnly`, TLS 1.2 note). |

## 14. Security Checks Overview

The auditor checks:
- **9 HTTP Security Headers:** `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Cross-Origin-Embedder-Policy`.
- **Cookie Security:** `Secure`, `HttpOnly`, `SameSite`, lifetime/expiration, `Domain`/`Path` scope, and `__Host-`/`__Secure-` prefixes (all values redacted).
- **TLS Certificate & Protocol:** Trust verification, expiration, validity period, issuer, subject, SANs, hostname verification, days remaining, and negotiated TLS version.
- **Redirects & Transport:** Manual chain inspection, SSRF hop blocking, loop detection, max-redirect limits, HTTPS→HTTP downgrade detection, and HTTP→HTTPS enforcement.

Full technical criteria are documented in [docs/security_checks.md](docs/security_checks.md).

## 15. Testing

Run the automated test suite (no external network access required):

```bash
pytest -v
```

Latest verified test run on Python 3.11.9 (Windows):

```text
83 passed in 2.07s
```

Tests cover URL validation and normalization, SSRF and IPv4-mapped IPv6 blocking, all 9 security headers (strong, weak, missing, and API vs HTML context), cookie flags and value redaction, expired/expiring/self-signed/hostname-mismatch TLS scenarios, redirect chains/loops/SSRF hop blocking/downgrades, weighted scoring with deduplication and caps, JSON/HTML XSS escaping/terminal ANSI stripping, timeout/connection failures, and an end-to-end local HTTP server CLI scan.

## 16. Known Limitations

See [docs/limitations.md](docs/limitations.md) for full details. Key points:

- Passive header/TLS assessment only — does **not** perform active exploitation or OWASP Top 10 vulnerability scanning.
- Does **not** perform full cipher-suite enumeration or strength grading (only inspects the verified certificate and single negotiated TLS protocol version).
- Residual DNS rebinding TOCTOU window exists in `requests` (the TLS socket itself pins the validated IP).
- Inspects a single target URL and its redirect target rather than crawling multiple application routes.

## 17. Future Enhancements

- Batch URL scanning from a file with rate limiting and summary CSV export.
- Multi-route profile support (e.g., comparing `/`, `/login`, and `/api/` headers).
- Optional full TLS cipher-suite / curve audit integration or dedicated `cryptography`-based offline certificate inspection.
- Configurable JSON/YAML scoring policy file loaded via CLI (`--config`).
- Custom pinned-DNS `urllib3` adapter to close the residual HTTP DNS rebinding window.
- CI/CD exit threshold flag (e.g., `--fail-below 75`).

## 18. Disclaimer & Authorized Use

This project is intended strictly for educational, defensive, and authorized security auditing purposes. Do not scan systems, domains, or infrastructure without explicit authorization from the owner. The authors assume no liability for misuse or damages resulting from running this software.

## 19. License

Released under the [MIT License](LICENSE).
