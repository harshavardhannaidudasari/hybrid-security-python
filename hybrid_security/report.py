from .config import SecurityConfig
from .finding import Finding, Severity


class SecurityReport:
    def __init__(self, findings: list[Finding]):
        self.findings = findings
        threshold = Severity[SecurityConfig.FAIL_ON_SEVERITY]
        self.passed = not any(not f.passed and f.severity.at_least(threshold) for f in findings)

    def failures_at_least(self, severity: Severity) -> list[Finding]:
        return [f for f in self.findings if not f.passed and f.severity.at_least(severity)]

    def summary(self) -> str:
        failed = sum(1 for f in self.findings if not f.passed)
        lines = [
            f"{len(self.findings)} checks, {len(self.findings) - failed} passed, {failed} failed, "
            f"overall passed={self.passed} (fail-on-severity={SecurityConfig.FAIL_ON_SEVERITY})"
        ]
        lines.extend(f"  {f}" for f in self.findings)
        return "\n".join(lines)
