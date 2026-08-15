# Hybrid Security Testing Framework (Python)

[![CI](https://github.com/harshavardhannaidudasari/hybrid-security-python/actions/workflows/ci.yml/badge.svg)](https://github.com/harshavardhannaidudasari/hybrid-security-python/actions/workflows/ci.yml)

A small, reusable, **non-destructive** security-testing library (`requests`
+ stdlib `ssl`/`socket` under the hood) built to be **imported by other
projects**, not just run standalone - the security-layer sibling to this
account's `hybrid-web-mobile-*`, `hybrid-selfheal-*`, `hybrid-api-*`,
`hybrid-db-*`, and `hybrid-perf-*` project families, and the Python port of
`hybrid-security-java`.

## What this is (and isn't)

This is **detection and reporting** tooling, not an exploit or attack
framework. Every check sends either a read-only request or a clearly
benign, standard test payload (the same kind a browser or a security
scanner like Mozilla Observatory would send) and inspects the *response*
for evidence of a problem - nothing here modifies or destroys data,
brute-forces credentials, or attempts to actually exploit anything it
finds. That boundary is intentional: this library defaults to scanning
[dummyjson.com](https://dummyjson.com), a public API sandbox this account
doesn't own, so "detect and report" is the appropriate scope.

`SecurityScanner().full_scan()` covers:

| Category | What it checks |
|---|---|
| HTTPS enforcement | Plain HTTP redirects to HTTPS (or refuses the connection) |
| TLS certificate | Certificate is currently valid (not expired) |
| Security headers | HSTS, X-Content-Type-Options, X-Frame-Options, CSP, Referrer-Policy, Permissions-Policy |
| CORS misconfiguration | Does the target reflect an arbitrary `Origin` back **and** allow credentials |
| Cookie security flags | `Secure`, `HttpOnly`, `SameSite` on any cookie the target sets |
| Sensitive data exposure | Does a 404/error response leak a stack trace or internal file path |
| Auth enforcement | Does a protected endpoint correctly reject a request with no token |
| Injection probes | Benign XSS/SQLi test payloads - reflected unescaped, or not |

Every finding carries a severity (`INFO`/`LOW`/`MEDIUM`/`HIGH`); the
overall `SecurityReport.passed` is `False` only if something at or above
`HYBRID_SECURITY_FAIL_ON_SEVERITY` (default `HIGH`) failed.

CI additionally runs **`osv-scanner`** against this project's own
dependencies (`requirements.txt`) - the "supply chain" leg of security
testing. It's informational (`|| true`), since a newly-disclosed advisory
in a transitive dependency shouldn't silently break CI.

## Using this as a library

```python
from hybrid_security import SecurityScanner, Severity

report = SecurityScanner().full_scan()
print(report.summary())

for critical in report.failures_at_least(Severity.HIGH):
    print("BLOCKING:", critical)
assert report.passed, f"security regression: {report.failures_at_least(Severity.HIGH)}"
```

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `HYBRID_API_BASE_URL` | `https://dummyjson.com` | Scan target (same variable name as `hybrid-api-*`) |
| `HYBRID_SECURITY_PROTECTED_PATH` | `/auth/me` | Endpoint used for the auth-enforcement check |
| `HYBRID_SECURITY_LOGIN_PATH` | `/auth/login` | Endpoint used for the cookie-flags check |
| `HYBRID_SECURITY_SEARCH_PATH` | `/products/search` | Endpoint used for the injection probes (`?q=...`) |
| `HYBRID_SECURITY_NOT_FOUND_PATH` | `/this-path-should-not-exist` | Endpoint used for the sensitive-data-exposure check |
| `HYBRID_SECURITY_FAIL_ON_SEVERITY` | `HIGH` | Minimum severity of a failed finding that flips overall `passed` to `False` |

## Setup

```bash
cd hybrid-security-python
pip install -r requirements.txt
```

## Running

```bash
pytest tests/ -v
```

## What's actually been verified (last real run)

`pytest` -> **5/5 passed** against the live `dummyjson.com` target, and the
scan genuinely found the same real issue independently verified via `curl`
before the Java reference was written:

- **PASS**: https-enforced, tls-certificate-valid, hsts-header,
  x-content-type-options-header, x-frame-options-header, cookie
  `Secure`/`HttpOnly` flags (both `accessToken`/`refreshToken`),
  sensitive-data-exposure, auth-rejects-missing-token, xss-reflection,
  sqli-reflection
- **FAIL (LOW)**: content-security-policy-header, referrer-policy-header,
  permissions-policy-header - all genuinely missing
- **FAIL (HIGH)**: cors-misconfiguration - dummyjson.com genuinely reflects
  an arbitrary `Origin` **and** sets `access-control-allow-credentials:
  true`, a real, documented CORS bug
- **FAIL (MEDIUM)**: cookie `SameSite` flag on both cookies - genuinely
  missing

The overall verdict is genuinely `passed=False` because of the real
HIGH-severity CORS finding - the test suite does not paper over this or
assert a false "all green";
`test_cors_misconfiguration_is_genuinely_detected` and
`test_overall_verdict_reflects_the_real_high_severity_finding` exist
specifically to prove the tool's fail path is trustworthy using a real,
independently-verified issue rather than a contrived one - same role the
deliberate negative test plays in every sibling family.

No bugs were hit porting this to Python - `requests` merges repeated
`Set-Cookie` response headers into one comma-joined string on
`response.headers`, which would have silently broken the per-cookie flag
parsing; used `response.raw.headers.getlist("Set-Cookie")` (the underlying
urllib3 `HTTPHeaderDict`) instead, which preserves them as separate
entries, and confirmed via the real login response (two cookies) that both
are parsed correctly.

## CI

`.github/workflows/ci.yml` on `master` runs the scan test suite against the
live target, then runs `osv-scanner` against this project's own
dependencies.
