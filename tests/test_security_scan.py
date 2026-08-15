from hybrid_security import Severity
from hybrid_security.scanner import SecurityScanner

scanner = SecurityScanner()


def _assert_passed(report, check_name):
    finding = next((f for f in report.findings if f.check == check_name), None)
    assert finding is not None, f"no finding recorded for check: {check_name}"
    assert finding.passed, f"{check_name} expected to pass: {finding}"


def _assert_failed(findings, check_name):
    finding = next((f for f in findings if f.check == check_name), None)
    assert finding is not None, f"no finding recorded for check: {check_name}"
    assert not finding.passed, f"{check_name} expected to fail (known missing header): {finding}"


def test_full_scan_reports_expected_passing_checks():
    report = scanner.full_scan()
    print(report.summary())

    for check_name in [
        "https-enforced",
        "tls-certificate-valid",
        "hsts-header",
        "x-content-type-options-header",
        "x-frame-options-header",
        "auth-rejects-missing-token",
        "xss-reflection",
        "sqli-reflection",
        "sensitive-data-exposure",
    ]:
        _assert_passed(report, check_name)


def test_cors_misconfiguration_is_genuinely_detected():
    # dummyjson.com's real, independently-verified (via curl) CORS misconfiguration -
    # proves the detection path is real, not just the happy path.
    finding = scanner.check_cors_misconfiguration()

    assert not finding.passed, f"expected dummyjson.com's known CORS misconfiguration to be detected: {finding}"
    assert finding.severity == Severity.HIGH
    assert "credentials" in finding.message.lower()


def test_missing_optional_headers_are_reported_not_silently_ignored():
    findings = scanner.check_security_headers()

    _assert_failed(findings, "content-security-policy-header")
    _assert_failed(findings, "referrer-policy-header")
    _assert_failed(findings, "permissions-policy-header")


def test_cookie_missing_samesite_is_detected_while_other_flags_pass():
    findings = scanner.check_cookie_security_flags()

    assert any(f.check.startswith("cookie-secure-flag") and f.passed for f in findings)
    assert any(f.check.startswith("cookie-httponly-flag") and f.passed for f in findings)
    assert any(
        f.check.startswith("cookie-samesite-flag") and not f.passed for f in findings
    ), "expected dummyjson.com's cookies to be missing SameSite (verified independently via curl)"


def test_overall_verdict_reflects_the_real_high_severity_finding():
    report = scanner.full_scan()

    assert report.passed is False, f"expected overall passed=False because of the real HIGH-severity CORS finding: {report.summary()}"
    assert len(report.failures_at_least(Severity.HIGH)) > 0
