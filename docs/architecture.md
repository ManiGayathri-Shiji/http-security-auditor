# Architecture Overview

The **HTTP Security Header & TLS Configuration Auditor** follows a modular, pipeline-oriented architecture designed for passive security auditing, testability, and strict SSRF safety.

## Module Layout

```text
http-security-auditor/
├── auditor.py                  # CLI entrypoint, logging, orchestration, exit codes
├── modules/
│   ├── __init__.py
│   ├── models.py               # Shared dataclasses, enums, and JSON serialization
│   ├── url_validator.py        # Normalization, scheme checks, DNS resolution & SSRF guard
│   ├── http_analyzer.py        # Hardened Requests session & header snapshot extraction
│   ├── redirect_analyzer.py    # Manual redirect hopping, loop detection, HTTP->HTTPS check
│   ├── headers.py              # Context-aware evaluator for 9 HTTP security headers
│   ├── cookies.py              # Raw Set-Cookie parsing, checks, and strict value redaction
│   ├── tls_analyzer.py         # Verified stdlib ssl/socket TLS certificate inspection
│   ├── scoring.py              # Configurable weighted scoring engine with deduplication
│   └── report_generator.py     # Terminal, JSON, and standalone HTML/CSS report renderers
├── tests/                      # Pytest unit and local-server integration tests
├── docs/
│   ├── architecture.md
│   ├── security_checks.md
│   └── limitations.md
├── reports/                    # Generated and sample scan reports
└── screenshots/                # Optional portfolio screenshots
```

## Execution Pipeline

```mermaid
flowchart TD
    A["CLI Input (auditor.py)"] --> B["URL Validator & SSRF Guard"]
    B -->|"Valid & Public IP"| C["Redirect Analyzer (manual hops)"]
    B -->|"Invalid / Private IP"| X["Exit Code 2 (Blocked)"]
    C -->|"Per-hop validation"| B
    C --> D["HTTP Header Analyzer (9 headers)"]
    C --> E["Cookie Security Analyzer (redacted)"]
    C -->|"If HTTPS"| F["TLS Analyzer (verified ssl/socket)"]
    D --> G["Scoring Engine (weighted + dedup)"]
    E --> G
    F --> G
    C --> G
    G --> H["Report Generator (Terminal / JSON / HTML)"]
```

## Key Security Design Decisions

1. **SSRF Protection by Default**: `modules/url_validator.py` restricts schemes to `http`/`https`, rejects embedded credentials, resolves DNS A/AAAA records, unwraps IPv4-mapped IPv6 addresses, and blocks private, loopback, link-local, CGNAT (`100.64.0.0/10`), multicast, reserved, unspecified, and cloud-metadata addresses.
2. **Per-Hop Redirect Validation**: `requests.Session` disables automatic redirects (`allow_redirects=False`) and environment proxies (`trust_env=False`). Every `Location` target is resolved and re-validated before any request is issued.
3. **DNS Rebinding Mitigation on TLS**: `modules/tls_analyzer.py` connects directly to the validated IP returned by `url_validator` while passing the original hostname as `server_hostname` for SNI and certificate hostname verification.
4. **Never Disable TLS Verification**: Both `requests` (`verify=True`) and `ssl.create_default_context()` enforce `CERT_REQUIRED`, `check_hostname=True`, and `TLSv1_2` minimum version.
5. **No Remote Body Execution or Bulk Download**: HTTP requests use `stream=True` and close immediately after capturing response headers.
6. **Strict Cookie Redaction**: `modules/cookies.py` parses raw `Set-Cookie` headers and immediately discards cookie values, storing only `"[REDACTED]"`.
7. **Safe Report Rendering**: HTML reports apply `html.escape()` to all untrusted values and embed a restrictive Content Security Policy (`default-src 'none'; style-src 'unsafe-inline'; img-src data:`). Terminal output strips ANSI escape sequences and control characters from server-supplied strings.
