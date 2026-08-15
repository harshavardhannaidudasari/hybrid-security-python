import os


def _env(key: str, fallback: str) -> str:
    value = os.environ.get(key)
    return value if value else fallback


class SecurityConfig:
    """Every setting has a HYBRID_SECURITY_* env var override, same convention
    as the hybrid-api-*, hybrid-db-*, and hybrid-perf-* sibling projects.
    Reuses HYBRID_API_BASE_URL (same variable name as hybrid-api-*) as the
    scan target, since this is meant to security-test the same kind of
    system.
    """

    TARGET_URL = _env("HYBRID_API_BASE_URL", "https://dummyjson.com")
    PROTECTED_PATH = _env("HYBRID_SECURITY_PROTECTED_PATH", "/auth/me")
    LOGIN_PATH = _env("HYBRID_SECURITY_LOGIN_PATH", "/auth/login")
    SEARCH_PATH = _env("HYBRID_SECURITY_SEARCH_PATH", "/products/search")
    NOT_FOUND_PATH = _env("HYBRID_SECURITY_NOT_FOUND_PATH", "/this-path-should-not-exist")
    FAIL_ON_SEVERITY = _env("HYBRID_SECURITY_FAIL_ON_SEVERITY", "HIGH")
