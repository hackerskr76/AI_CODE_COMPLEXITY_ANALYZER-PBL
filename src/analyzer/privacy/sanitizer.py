"""Language-Agnostic PII and secrets sanitizer for source code strings.

Redacts API keys, Bearer/JWT tokens, AWS/GCP/Azure keys, private cryptographic keys,
database connection URLs, emails, IPv4/IPv6 addresses, and hardcoded credentials across
Python, JavaScript, TypeScript, Java, C/C++, C#, Go, Rust, PHP, Ruby, and configuration files.
Guaranteed safe against catastrophic backtracking (ReDoS).
"""

from __future__ import annotations

import logging
import re
from typing import Dict, List, Pattern, Tuple

from src.analyzer.schemas import RedactionSummary

logger = logging.getLogger(__name__)

# Pre-compiled high-performance redaction rules: (Category, Regex, Replacement)
# All patterns are constructed without nested indefinite repetitions to prevent ReDoS (CWE-1333).
_REDACTION_RULES: List[Tuple[str, Pattern[str], str]] = [
    # 1. Private Cryptographic Keys (PEM blocks)
    (
        "private_key",
        re.compile(
            r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # 2. Known high-entropy token prefixes (Stripe, GitHub, Slack, GitLab)
    (
        "token",
        re.compile(r"(?i)\b(sk_live_|pk_live_|ghp_|gho_|ghu_|ghs_|ghr_|glpat-|xoxb-|xoxp-)[0-9a-zA-Z\-_]{10,}\b"),
        "[REDACTED_TOKEN]",
    ),
    # 3. Google Cloud / Gemini API Keys
    (
        "api_key",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "[REDACTED_SECRET]",
    ),
    # 4. AWS Access Key IDs
    (
        "api_key",
        re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_SECRET]",
    ),
    # 5. JSON Web Tokens (JWT)
    (
        "token",
        re.compile(r"\beyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]+\b"),
        "[REDACTED_TOKEN]",
    ),
    # 6. Authorization Bearer Headers
    (
        "token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
        "Bearer [REDACTED_TOKEN]",
    ),
    # 7. Database Connection URLs (PostgreSQL, MySQL, MongoDB, Redis, MSSQL)
    (
        "database_url",
        re.compile(r"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|sqlite|mssql):\/\/[^\s\"'<>]+"),
        "[REDACTED_DATABASE_URL]",
    ),
    # 8. C/C++ #define secrets
    (
        "secret",
        re.compile(
            r'(?i)#define\s+([a-zA-Z0-9_]*(?:api_?key|secret|token|password|auth_?token|client_?secret)[a-zA-Z0-9_]*)\s+["\'](?!\[REDACTED_)([^"\']+)["\']'
        ),
        r'#define \1 "[REDACTED_SECRET]"',
    ),
    # 9. Multi-language variable declarations containing secrets
    (
        "secret",
        re.compile(
            r'(?i)(?:const|let|var|String|final|val|\$)?\s*'
            r'([a-zA-Z0-9_]*(?:api_?key|secret|token|password|auth_?token|client_?secret)[a-zA-Z0-9_]*)\s*'
            r'[:=]\s*["\'](?!\[REDACTED_)([^"\']+)["\']'
        ),
        r'\1 = "[REDACTED_SECRET]"',
    ),
    # 10. Environment file (.env) key-value assignments
    (
        "secret",
        re.compile(
            r'(?i)^([A-Z0-9_]*(?:API_?KEY|SECRET|TOKEN|PASSWORD|AUTH)[A-Z0-9_]*)\s*=\s*(?!\[REDACTED_)([^\s#]+)',
            re.MULTILINE,
        ),
        r'\1="[REDACTED_SECRET]"',
    ),
    # 11. Email addresses
    (
        "email",
        re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    # 12. IPv4 addresses (excluding loopback 127.0.0.1)
    (
        "ip_address",
        re.compile(r"\b(?!127\.0\.0\.1\b)(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"),
        "[REDACTED_IP]",
    ),
    # 13. IPv6 addresses
    (
        "ip_address",
        re.compile(r"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:[A-Fa-f0-9]{1,4}\b"),
        "[REDACTED_IP]",
    ),
]


class CodeSanitizer:
    """Scans polyglot source code and replaces sensitive credentials with safe placeholders."""

    def __init__(self) -> None:
        self.redaction_count: int = 0
        self.last_summary: RedactionSummary = RedactionSummary(total_redacted=0, categories={})

    def sanitize(self, code_str: str) -> str:
        """Return a redacted copy of *code_str* with PII/secrets replaced.

        Args:
            code_str: Raw source code in any supported programming language.

        Returns:
            Sanitised source code string with safe replacement placeholders.
        """
        sanitized_code, _ = self.sanitize_with_summary(code_str)
        return sanitized_code

    def sanitize_with_summary(self, code_str: str) -> Tuple[str, RedactionSummary]:
        """Redact secrets and return both cleaned code and detailed telemetry.

        Args:
            code_str: Raw source code string.

        Returns:
            A tuple of (sanitized_code, RedactionSummary).
        """
        sanitized = code_str
        category_counts: Dict[str, int] = {}
        pass_total = 0

        for category, pattern, replacement in _REDACTION_RULES:
            sanitized, count = pattern.subn(replacement, sanitized)
            if count > 0:
                category_counts[category] = category_counts.get(category, 0) + count
                pass_total += count
                logger.debug("Redacted %d instance(s) of %s", count, category)

        self.redaction_count += pass_total
        summary = RedactionSummary(total_redacted=pass_total, categories=category_counts)
        self.last_summary = summary

        if pass_total > 0:
            logger.info("CodeSanitizer scrubbed %d sensitive item(s)", pass_total)

        return sanitized, summary

    def get_last_summary(self) -> RedactionSummary:
        """Return the telemetry summary from the most recent sanitization pass."""
        return self.last_summary
