# Security Checks Reference

This document details every passive configuration check performed by the auditor, its contextual logic, and its severity classification.

## Severity Scale

| Severity | Criteria | Default Score Deduction |
| :--- | :--- | :---: |
| **Critical** | Expired certificate, hostname mismatch, invalid certificate validity window, or severe verification failure | -25 |
| **High** | Plaintext HTTP without HTTPS enforcement, HTTPS-to-HTTP downgrade, unsafe/SSRF redirect, self-signed/untrusted certificate, imminent cert expiry (≤ 14 days), legacy TLS (< 1.2), missing `Secure` on sensitive cookies, `SameSite=None` without `Secure` | -15 |
| **Medium** | Missing HSTS/CSP/XFO/XCTO on applicable HTML responses, `unsafe-inline`/`unsafe-eval`/wildcard CSP directives, `Referrer-Policy: unsafe-url`, missing `Secure` on general cookies, missing `HttpOnly`/`SameSite` on sensitive cookies, redirect loops, cert expiring within 30 days | -8 |
| **Low** | Short HSTS `max-age`, missing `Referrer-Policy`/`Permissions-Policy` on HTML, temporary HTTP→HTTPS redirect, long redirect chain (> 3 hops), broad cookie `Domain`, cert validity > 398 days | -3 |
| **Informational** | Optional hardening headers (COOP, CORP, COEP), CSRF cookie without `HttpOnly`, HSTS sent on HTTP, TLS 1.2 note (TLS 1.3 recommended), non-HTML context notes | 0 |

## 1. HTTP Security Headers (`modules/headers.py`)

| Header | Evaluation Logic | Context Nuance |
| :--- | :--- | :--- |
| `Strict-Transport-Security` | Checks presence, valid numeric `max-age`, `>= 15768000s` (6 mo), `>= 31536000s` (1 yr), `includeSubDomains`, `preload` prerequisites, duplicate headers | Marked **Not Applicable** over HTTP (browsers ignore HSTS on HTTP) |
| `Content-Security-Policy` | Checks enforcement vs `Report-Only`, `default-src`/`script-src` wildcards, `'unsafe-inline'`, `'unsafe-eval'`, `data:`/`http:` schemes, `object-src`, `base-uri`, `frame-ancestors` | Lower severity on non-HTML JSON/API responses; `'unsafe-inline'` downgraded to Informational when paired with a nonce, hash, or `'strict-dynamic'` |
| `X-Frame-Options` | Accepts `DENY` or `SAMEORIGIN`; flags deprecated `ALLOW-FROM` and invalid values | If CSP `frame-ancestors` is present, missing XFO is downgraded to **Informational** (legacy browsers only) |
| `X-Content-Type-Options` | Requires exact `nosniff` value (case-insensitive) | Medium on HTML, Low on non-HTML API responses |
| `Referrer-Policy` | Evaluates comma-separated fallback lists right-to-left (browser spec). Accepts `no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin` | Flags `unsafe-url` as Medium; other leaky values as Low |
| `Permissions-Policy` | Checks presence, legacy `Feature-Policy`, and wildcard `*` on sensitive APIs (`camera`, `microphone`, `geolocation`, `payment`, `usb`, etc.) | Low on HTML, Informational on non-HTML |
| `Cross-Origin-Opener-Policy` | Validates `same-origin`, `same-origin-allow-popups`, `noopener-allow-popups`, `unsafe-none` | Missing is **Informational** (can affect OAuth popups) |
| `Cross-Origin-Resource-Policy` | Validates `same-origin`, `same-site`, `cross-origin` | Missing is **Informational** (depends on whether assets are public) |
| `Cross-Origin-Embedder-Policy` | Validates `require-corp`, `credentialless`, `unsafe-none` | Missing is **Informational** (only required for cross-origin isolation) |

## 2. Cookie Security (`modules/cookies.py`)

Evaluates every raw `Set-Cookie` header (preserving duplicates via `urllib3` `getlist()`). Cookie values are immediately discarded and replaced with `[REDACTED]`.

- **Cookie Prefixes**: Validates `__Host-` (`Secure`, `Path=/`, no `Domain`) and `__Secure-` (`Secure`).
- **`Secure`**: Flags missing `Secure` (High on sensitive/session names, Medium on general cookies).
- **`HttpOnly`**: Flags missing `HttpOnly` (Medium on sensitive names, Low on general names, **Informational** on `csrf`/`xsrf` double-submit tokens).
- **`SameSite`**: Flags unset `SameSite`, `SameSite=None` without `Secure` (High), `SameSite=None; Secure` (Informational), and invalid values.
- **Expiration / Lifetime**: Skips expired/deletion cookies (`Max-Age<=0` or past `Expires`). Flags sensitive cookies exceeding 30 days (Low) or 365 days (Medium).
- **Scope (`Domain` / `Path`)**: Flags leading-dot or parent-domain `Domain` sharing across subdomains, and notes root `Path=/` on sensitive cookies.

## 3. TLS Certificate & Protocol (`modules/tls_analyzer.py`)

Uses Python's standard library `ssl` and `socket` with strict defaults (`CERT_REQUIRED`, `check_hostname=True`, minimum `TLSv1_2`).

- Certificate trust/chain verification (never disabled)
- Hostname verification against Subject Alternative Names (SAN)
- Expiration (`notAfter`), `notBefore`, and days remaining
- Total validity period (flags `> 398` days per CA/B Forum baseline)
- Subject, Issuer, Serial Number, and SAN (DNS/IP) extraction
- Negotiated TLS protocol version (`TLSv1.3`, `TLSv1.2`, legacy protocol detection)
- Specific classification of verification failures (expired, self-signed, hostname mismatch, untrusted issuer)

## 4. Redirect & HTTPS Enforcement (`modules/redirect_analyzer.py`)

- Manual hop-by-hop redirect tracking (`301`, `302`, `303`, `307`, `308`)
- Relative URL resolution via `urljoin`
- Per-hop SSRF validation (blocks private/loopback/link-local/metadata IPs and non-HTTP(S) schemes before connecting)
- Circular redirect loop detection
- Configurable maximum redirect limit (default 10) and long-chain warning (`> 3` hops)
- HTTPS-to-HTTP downgrade detection
- HTTP-to-HTTPS upgrade verification (including passive port-80 probe for default HTTPS port `443`)
