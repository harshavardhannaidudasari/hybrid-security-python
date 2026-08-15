import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

import requests

from .config import SecurityConfig
from .finding import Finding, Severity

_STACK_TRACE_PATTERN = re.compile(
    r"(exception|traceback|at [a-z0-9_.]+\.[a-z]+\(|stack ?trace|/(usr|home|var)/|[a-z]:\\\\)",
    re.IGNORECASE,
)

_CORS_PROBE_ORIGIN = "https://hybrid-security-cors-probe.example"
_XSS_PAYLOAD = "<script>hybridSecurityProbe(1)</script>"
_SQLI_PAYLOAD = "' OR '1'='1"


class SecurityScanner:
    """Reusable, non-destructive security-testing library meant to be
    imported by other projects - same intent as ApiClient/DbClient/
    LoadTestRunner in the sibling hybrid-api-*, hybrid-db-*, and
    hybrid-perf-* families. Every check sends only benign, standard
    read-only or clearly-labeled test-payload requests - this detects and
    reports issues, it does not exploit them.
    """

    def full_scan(self) -> "SecurityReport":
        from .report import SecurityReport

        findings: list[Finding] = []
        findings.append(self.check_https_enforced())
        findings.append(self.check_tls_certificate_valid())
        findings.extend(self.check_security_headers())
        findings.append(self.check_cors_misconfiguration())
        findings.extend(self.check_cookie_security_flags())
        findings.append(self.check_sensitive_data_exposure())
        findings.append(self.check_auth_rejects_missing_token())
        findings.extend(self.check_injection_probes())
        return SecurityReport(findings)

    def check_https_enforced(self) -> Finding:
        http_url = SecurityConfig.TARGET_URL.replace("https://", "http://", 1)
        try:
            response = requests.get(http_url, allow_redirects=False, timeout=10)
            location = response.headers.get("location", "")
            if 300 <= response.status_code < 400 and location.startswith("https://"):
                return Finding.ok("https-enforced", "plain HTTP redirects to HTTPS")
            return Finding.fail(
                "https-enforced", Severity.HIGH,
                f"plain HTTP did not redirect to HTTPS (status {response.status_code})",
            )
        except requests.RequestException as e:
            return Finding.ok("https-enforced", f"plain HTTP connection was refused: {e}")

    def check_tls_certificate_valid(self) -> Finding:
        host = urlparse(SecurityConfig.TARGET_URL).hostname
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
            not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            if not_after > datetime.now(timezone.utc):
                return Finding.ok("tls-certificate-valid", "server certificate is currently valid")
            return Finding.fail("tls-certificate-valid", Severity.HIGH, f"certificate expired on {not_after}")
        except Exception as e:
            return Finding.fail("tls-certificate-valid", Severity.HIGH, f"certificate check failed: {e}")

    def check_security_headers(self) -> list[Finding]:
        findings = []
        try:
            response = requests.get(SecurityConfig.TARGET_URL, timeout=10)
            headers = {k.lower(): v for k, v in response.headers.items()}
            findings.append(self._header_finding(headers, "strict-transport-security", "hsts-header", Severity.MEDIUM))
            findings.append(self._header_finding(headers, "x-content-type-options", "x-content-type-options-header", Severity.LOW))
            findings.append(self._header_finding(headers, "x-frame-options", "x-frame-options-header", Severity.MEDIUM))
            findings.append(self._header_finding(headers, "content-security-policy", "content-security-policy-header", Severity.LOW))
            findings.append(self._header_finding(headers, "referrer-policy", "referrer-policy-header", Severity.LOW))
            findings.append(self._header_finding(headers, "permissions-policy", "permissions-policy-header", Severity.LOW))
        except requests.RequestException as e:
            findings.append(Finding.fail("security-headers", Severity.HIGH, f"request failed: {e}"))
        return findings

    @staticmethod
    def _header_finding(headers: dict, header_name: str, check_name: str, severity: Severity) -> Finding:
        if header_name in headers:
            return Finding.ok(check_name, f"{header_name} is present")
        return Finding.fail(check_name, severity, f"{header_name} header is missing")

    def check_cors_misconfiguration(self) -> Finding:
        try:
            response = requests.get(SecurityConfig.TARGET_URL, headers={"Origin": _CORS_PROBE_ORIGIN}, timeout=10)
            allow_origin = response.headers.get("access-control-allow-origin", "")
            allows_credentials = response.headers.get("access-control-allow-credentials", "").lower() == "true"
            if allow_origin == _CORS_PROBE_ORIGIN and allows_credentials:
                return Finding.fail(
                    "cors-misconfiguration", Severity.HIGH,
                    f"reflects arbitrary Origin ({_CORS_PROBE_ORIGIN}) AND allows credentials - "
                    "any website can make authenticated requests on a logged-in user's behalf",
                )
            return Finding.ok("cors-misconfiguration", "does not reflect an arbitrary origin with credentials allowed")
        except requests.RequestException as e:
            return Finding.fail("cors-misconfiguration", Severity.MEDIUM, f"request failed: {e}")

    def check_cookie_security_flags(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            response = requests.post(
                SecurityConfig.TARGET_URL + SecurityConfig.LOGIN_PATH,
                json={"username": "emilys", "password": "emilyspass"},
                timeout=10,
            )
            # requests' Response.headers merges repeated Set-Cookie headers into one comma-joined
            # string; the raw urllib3 HTTPHeaderDict preserves them as separate entries via getlist().
            raw_cookies = response.raw.headers.getlist("Set-Cookie") if response.raw else None
            if not raw_cookies:
                findings.append(Finding.ok("cookie-security-flags", "no cookies were set to check"))
                return findings
            for cookie in raw_cookies:
                name = cookie.split("=", 1)[0].strip()
                lower = cookie.lower()
                findings.append(
                    Finding.ok(f"cookie-secure-flag[{name}]", "Secure flag present") if "secure" in lower
                    else Finding.fail(f"cookie-secure-flag[{name}]", Severity.HIGH, "Secure flag missing")
                )
                findings.append(
                    Finding.ok(f"cookie-httponly-flag[{name}]", "HttpOnly flag present") if "httponly" in lower
                    else Finding.fail(f"cookie-httponly-flag[{name}]", Severity.MEDIUM, "HttpOnly flag missing")
                )
                findings.append(
                    Finding.ok(f"cookie-samesite-flag[{name}]", "SameSite flag present") if "samesite" in lower
                    else Finding.fail(f"cookie-samesite-flag[{name}]", Severity.MEDIUM, "SameSite flag missing")
                )
        except requests.RequestException as e:
            findings.append(Finding.fail("cookie-security-flags", Severity.MEDIUM, f"request failed: {e}"))
        return findings

    def check_sensitive_data_exposure(self) -> Finding:
        try:
            response = requests.get(SecurityConfig.TARGET_URL + SecurityConfig.NOT_FOUND_PATH, timeout=10)
            if _STACK_TRACE_PATTERN.search(response.text):
                return Finding.fail(
                    "sensitive-data-exposure", Severity.HIGH,
                    "error response appears to leak a stack trace or internal file path",
                )
            return Finding.ok("sensitive-data-exposure", "error response does not appear to leak internals")
        except requests.RequestException as e:
            return Finding.fail("sensitive-data-exposure", Severity.LOW, f"request failed: {e}")

    def check_auth_rejects_missing_token(self) -> Finding:
        try:
            response = requests.get(SecurityConfig.TARGET_URL + SecurityConfig.PROTECTED_PATH, timeout=10)
            if response.status_code in (401, 403):
                return Finding.ok(
                    "auth-rejects-missing-token", f"protected endpoint returned {response.status_code} with no token"
                )
            return Finding.fail(
                "auth-rejects-missing-token", Severity.HIGH,
                f"protected endpoint returned {response.status_code} with no token (expected 401/403)",
            )
        except requests.RequestException as e:
            return Finding.fail("auth-rejects-missing-token", Severity.MEDIUM, f"request failed: {e}")

    def check_injection_probes(self) -> list[Finding]:
        return [
            self._injection_probe("xss-reflection", _XSS_PAYLOAD),
            self._injection_probe("sqli-reflection", _SQLI_PAYLOAD),
        ]

    def _injection_probe(self, check_name: str, payload: str) -> Finding:
        try:
            url = SecurityConfig.TARGET_URL + SecurityConfig.SEARCH_PATH + "?q=" + quote(payload)
            response = requests.get(url, timeout=10)
            if payload in response.text:
                return Finding.fail(check_name, Severity.HIGH, "test payload was reflected unescaped in the response body")
            return Finding.ok(check_name, "test payload was not reflected unescaped")
        except requests.RequestException as e:
            return Finding.fail(check_name, Severity.LOW, f"request failed: {e}")
