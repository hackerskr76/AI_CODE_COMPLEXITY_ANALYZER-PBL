"""Unit tests for language-agnostic PII and secrets sanitization."""

from src.analyzer.privacy.sanitizer import CodeSanitizer


def test_sanitizer_javascript_const_let():
    """Verify redaction in JavaScript / TypeScript variable syntax."""
    sanitizer = CodeSanitizer()
    js_code = """
    const apiKey = "sk_live_998127391823791823";
    let userToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.doNotLeakThisSecretKey";
    """
    clean = sanitizer.sanitize(js_code)
    assert "sk_live_998127391823791823" not in clean
    assert "[REDACTED_TOKEN]" in clean


def test_sanitizer_java_and_c_define():
    """Verify redaction in Java/C/C++ assignment syntax."""
    sanitizer = CodeSanitizer()
    c_code = """
    #define API_SECRET "secret_pass_12345678"
    String dbPassword = "SuperSecretPassword123";
    """
    clean = sanitizer.sanitize(c_code)
    assert "secret_pass_12345678" not in clean
    assert "SuperSecretPassword123" not in clean
    assert "[REDACTED_SECRET]" in clean


def test_sanitizer_database_urls():
    """Verify redaction of database credentials across connection URIs."""
    sanitizer = CodeSanitizer()
    code = 'const uri = "postgres://admin:secretPass@db.internal:5432/production";'
    clean = sanitizer.sanitize(code)
    assert "admin:secretPass" not in clean
    assert "[REDACTED_DATABASE_URL]" in clean


def test_sanitizer_network_and_emails():
    """Verify redaction of IPv4, IPv6, and email addresses."""
    sanitizer = CodeSanitizer()
    code = """
    contact = "admin-security@enterprise.corp"
    server_ip = "192.168.1.150"
    ipv6_node = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
    """
    clean = sanitizer.sanitize(code)
    assert "admin-security@enterprise.corp" not in clean
    assert "[REDACTED_EMAIL]" in clean
    assert "192.168.1.150" not in clean
    assert "[REDACTED_IP]" in clean


def test_sanitizer_redaction_summary():
    """Verify detailed redaction telemetry summary and category counts."""
    sanitizer = CodeSanitizer()
    code = """
    key = "sk_live_1234567890abcdef"
    email = "test@domain.com"
    ip = "10.0.0.5"
    """
    cleaned, summary = sanitizer.sanitize_with_summary(code)
    assert summary.total_redacted >= 3
    assert "token" in summary.categories or "secret" in summary.categories
    assert "email" in summary.categories
    assert "ip_address" in summary.categories
    assert sanitizer.get_last_summary().total_redacted == summary.total_redacted

