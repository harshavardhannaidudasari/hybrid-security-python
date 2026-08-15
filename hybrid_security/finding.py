from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def at_least(self, threshold: "Severity") -> bool:
        return self >= threshold


@dataclass(frozen=True)
class Finding:
    check: str
    severity: Severity
    passed: bool
    message: str

    @staticmethod
    def ok(check: str, message: str) -> "Finding":
        return Finding(check, Severity.INFO, True, message)

    @staticmethod
    def fail(check: str, severity: Severity, message: str) -> "Finding":
        return Finding(check, severity, False, message)

    def __str__(self) -> str:
        status = "PASS" if self.passed else "FAIL"
        return f"[{status}] {self.severity.name}: {self.check} - {self.message}"
