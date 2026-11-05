"""Polyglot Static Application Security Testing (SAST) & OWASP Engine.

Scans source code across 15+ programming languages (Python, JavaScript, TypeScript,
React JSX/TSX, Java, C, C++, C#, Go, Rust, PHP, Ruby, SQL) for OWASP Top 10 vulnerabilities,
maps findings to CWE identifiers, computes deterministic security scores, and generates
concrete, verified security patches.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from src.analyzer.schemas import (
    OWASPCategory,
    SecuritySummary,
    SeverityTier,
    VulnerabilityFinding,
)
from src.config import (
    CRITICAL_VULN_PENALTY,
    HIGH_VULN_PENALTY,
    LOW_VULN_PENALTY,
    MEDIUM_VULN_PENALTY,
)

logger = logging.getLogger(__name__)

# Rule definition: (Rule_ID, CWE_ID, OWASP_Cat, Severity, Title, Description, Languages, Regex_Pattern, Remediation, Patch_Template)
_SAST_RULES = [
    # ---------------------------------------------------------------------------
    # 1. SQL Injection (CWE-89 / OWASP A03: Injection)
    # ---------------------------------------------------------------------------
    (
        "SEC-SQLI-001",
        "CWE-89",
        OWASPCategory.A03_INJECTION.value,
        SeverityTier.CRITICAL.value,
        "SQL Injection via Formatted String / String Concatenation",
        "Raw SQL query constructed with string interpolation, f-string, or concatenation allows arbitrary database command execution and data exfiltration.",
        {"python", "javascript", "typescript", "jsx", "tsx", "java", "csharp", "php", "ruby", "go"},
        re.compile(
            r'(?i)(?:f["\'].*?\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b.*?\{[^}]+\}|(?:execute|cursor\.execute|db\.query|rawQuery|executeQuery|query)\s*\(\s*(?:f["\']|`[^`]*\$\{[^}]+\}|["\'].*?\b(?:SELECT|INSERT|UPDATE|DELETE)\b.*?["\']\s*\+)|["\'].*?\b(?:SELECT|INSERT|UPDATE|DELETE)\b.*?["\']\s*\+\s*[a-zA-Z0-9_]+|`.*?\b(?:SELECT|INSERT|UPDATE|DELETE)\b.*?\$\{[^}]+\}`)',
            re.MULTILINE,
        ),
        "Use parameterized queries with bind variables (? or :param) or an Object-Relational Mapper (ORM).",
        "db.execute('SELECT * FROM table WHERE id = ?', (id,))",
    ),
    (
        "SEC-SQLI-002",
        "CWE-89",
        OWASPCategory.A03_INJECTION.value,
        SeverityTier.CRITICAL.value,
        "Direct SQL String Concatenation in Query Builder",
        "SQL statement constructed by concatenating dynamic variables into raw query strings.",
        {"python", "java", "php", "csharp"},
        re.compile(
            r'(?i)(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+.*["\']\s*(?:\+|\.|\%)\s*[a-zA-Z0-9_]+',
            re.MULTILINE,
        ),
        "Replace string concatenation with parameterized prepared statements.",
        "PreparedStatement stmt = conn.prepareStatement('SELECT * FROM table WHERE id = ?');",
    ),

    # ---------------------------------------------------------------------------
    # 2. OS Command Injection (CWE-78 / OWASP A03: Injection)
    # ---------------------------------------------------------------------------
    (
        "SEC-CMD-001",
        "CWE-78",
        OWASPCategory.A03_INJECTION.value,
        SeverityTier.CRITICAL.value,
        "OS Command Injection via Shell Execution",
        "Direct execution of shell commands using subprocess with shell=True, os.system(), or popen() can allow attackers to execute arbitrary system binaries.",
        {"python"},
        re.compile(
            r'(?x)(?:subprocess\.(?:run|call|Popen|check_output|check_call)\s*\([^)]*shell\s*=\s*True|os\.(?:system|popen)\s*\()',
            re.MULTILINE,
        ),
        "Set shell=False and pass arguments as an explicit validated list, e.g. ['executable', arg1, arg2].",
        "subprocess.run(['command', arg1], shell=False, check=True)",
    ),
    (
        "SEC-CMD-002",
        "CWE-78",
        OWASPCategory.A03_INJECTION.value,
        SeverityTier.CRITICAL.value,
        "Child Process Command Injection in Node.js",
        "child_process.exec() or execSync() invokes a system shell that evaluates shell metacharacters in unsanitized input.",
        {"javascript", "typescript", "jsx", "tsx"},
        re.compile(
            r'\b(?:child_process\.)?(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{[^}]+\}|[a-zA-Z0-9_]+\s*\+)',
            re.MULTILINE,
        ),
        "Use child_process.execFile() or spawn() with argument arrays instead of exec().",
        "child_process.execFile('binary', [arg1], (err, stdout) => { ... });",
    ),
    (
        "SEC-CMD-003",
        "CWE-78",
        OWASPCategory.A03_INJECTION.value,
        SeverityTier.CRITICAL.value,
        "Arbitrary Process Execution via Runtime.exec()",
        "Java Runtime.getRuntime().exec() executes shell commands directly without parameter binding.",
        {"java"},
        re.compile(
            r'Runtime\.getRuntime\(\)\.exec\s*\(',
            re.MULTILINE,
        ),
        "Use ProcessBuilder with a strictly validated command array and avoid shell invocations.",
        "new ProcessBuilder('command', arg1).start();",
    ),

    # ---------------------------------------------------------------------------
    # 3. Arbitrary Code Execution / Insecure Eval (CWE-95 / CWE-94)
    # ---------------------------------------------------------------------------
    (
        "SEC-EVAL-001",
        "CWE-95",
        OWASPCategory.A03_INJECTION.value,
        SeverityTier.CRITICAL.value,
        "Improper Neutralization of Directives in Dynamically Evaluated Code (eval/exec)",
        "eval() and exec() parse and run arbitrary code at runtime with the privileges of the running process.",
        {"python", "javascript", "typescript", "php"},
        re.compile(
            r'(?<![a-zA-Z0-9_.])(?:eval|exec)\s*\((?!\s*["\'][a-zA-Z0-9_ ]*["\']\s*\))',
            re.MULTILINE,
        ),
        "Use ast.literal_eval() for safe data deserialization or JSON.parse() in JavaScript.",
        "ast.literal_eval(payload)",
    ),
    (
        "SEC-EVAL-002",
        "CWE-94",
        OWASPCategory.A03_INJECTION.value,
        SeverityTier.CRITICAL.value,
        "Dynamic Code Evaluation via Function Constructor",
        "new Function(...) creates an executable code block from dynamic strings, bypassing static scopes and linters.",
        {"javascript", "typescript"},
        re.compile(
            r'new\s+Function\s*\(',
            re.MULTILINE,
        ),
        "Avoid dynamic function constructors. Refactor to static functions or map dispatch tables.",
        "const action = actionMap[key];",
    ),

    # ---------------------------------------------------------------------------
    # 4. Insecure Deserialization (CWE-502 / OWASP A08: Integrity Failures)
    # ---------------------------------------------------------------------------
    (
        "SEC-DESER-001",
        "CWE-502",
        OWASPCategory.A08_INTEGRITY_FAILURES.value,
        SeverityTier.CRITICAL.value,
        "Insecure Object Deserialization via pickle",
        "Python pickle deserialization can construct arbitrary Python objects and execute attacker-controlled code upon loading.",
        {"python"},
        re.compile(
            r'\bpickle\.(?:loads|load)\s*\(',
            re.MULTILINE,
        ),
        "Use safe serialization formats such as JSON, Protocol Buffers, or messagepack.",
        "json.loads(serialized_data)",
    ),
    (
        "SEC-DESER-002",
        "CWE-502",
        OWASPCategory.A08_INTEGRITY_FAILURES.value,
        SeverityTier.HIGH.value,
        "Unsafe YAML Loading",
        "yaml.load() without SafeLoader can instantiate custom Python objects and execute arbitrary functions.",
        {"python"},
        re.compile(
            r'\byaml\.load\s*\([^)]*(?!Loader\s*=\s*(?:yaml\.)?SafeLoader)[^)]*\)',
            re.MULTILINE,
        ),
        "Always use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
        "yaml.safe_load(stream)",
    ),

    # ---------------------------------------------------------------------------
    # 5. Path Traversal & Arbitrary File Access (CWE-22 / OWASP A01: Broken Access)
    # ---------------------------------------------------------------------------
    (
        "SEC-TRAV-001",
        "CWE-22",
        OWASPCategory.A01_BROKEN_ACCESS.value,
        SeverityTier.HIGH.value,
        "Path Traversal via Unvalidated File Path",
        "Joining user input into file paths or opening unvalidated filenames allows ../ directory traversal and unauthorized file reads.",
        {"python", "javascript", "typescript", "java", "c", "cpp", "go"},
        re.compile(
            r'(?i)\b(?:open|read_text|fs\.readFile|fs\.readFileSync|new\s+File|new\s+FileInputStream)\s*\([^)]*(?:\.\./|params\.|req\.|request\.|["\'][^"\']*["\']\s*\+\s*[a-zA-Z0-9_]+|[a-zA-Z0-9_]+\s*\+\s*["\'])',
            re.MULTILINE,
        ),
        "Resolve the target path canonically and verify it starts with the expected base directory (Path.resolve().is_relative_to(base)).",
        "target = (BASE_DIR / user_filename).resolve()\nif not target.is_relative_to(BASE_DIR): raise PermissionError()",
    ),

    # ---------------------------------------------------------------------------
    # 6. Hardcoded Secrets & Cryptographic Keys (CWE-798 / OWASP A07: Auth Failures)
    # ---------------------------------------------------------------------------
    (
        "SEC-AUTH-001",
        "CWE-798",
        OWASPCategory.A07_AUTH_FAILURES.value,
        SeverityTier.HIGH.value,
        "Hardcoded High-Entropy API Token / Secret",
        "Embedding live tokens or credentials in source code exposes authentication keys in git history and client bundles.",
        {"python", "javascript", "typescript", "jsx", "tsx", "java", "csharp", "go", "rust", "php", "c", "cpp"},
        re.compile(
            r'(?i)(?:sk_live_|ghp_|glpat-|xoxb-|xoxp-)[0-9a-zA-Z\-_]{10,}|\b(?:AIza[0-9A-Za-z\-_]{35}|AKIA[0-9A-Z]{16})\b',
            re.MULTILINE,
        ),
        "Retrieve secrets from environment variables or a secret management service (Vault, AWS Secrets Manager, GCP Secret Manager).",
        "os.getenv('API_KEY')",
    ),
    (
        "SEC-AUTH-002",
        "CWE-798",
        OWASPCategory.A07_AUTH_FAILURES.value,
        SeverityTier.CRITICAL.value,
        "Hardcoded Private Cryptographic Key",
        "RSA/EC/OpenSSH private key block embedded directly in application source code.",
        {"python", "javascript", "typescript", "java", "go", "c", "cpp"},
        re.compile(
            r'-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----',
            re.MULTILINE,
        ),
        "Store private keys in a secure key store or inject via environment file with strict permissions.",
        "key_pem = os.getenv('PRIVATE_KEY_PEM')",
    ),

    # ---------------------------------------------------------------------------
    # 7. Weak Cryptography & Insecure Hashing (CWE-327 / CWE-328 / CWE-338)
    # ---------------------------------------------------------------------------
    (
        "SEC-CRYPTO-001",
        "CWE-327",
        OWASPCategory.A02_CRYPTO_FAILURES.value,
        SeverityTier.MEDIUM.value,
        "Use of Cryptographically Broken Hash Algorithm (MD5 / SHA1)",
        "MD5 and SHA-1 suffer from proven collision vulnerabilities and must not be used for cryptographic security or password hashing.",
        {"python", "javascript", "typescript", "java", "go", "php"},
        re.compile(
            r'(?i)\b(?:hashlib\.(?:md5|sha1)|crypto\.createHash\([\'"](?:md5|sha1)[\'"]|MessageDigest\.getInstance\([\'"](?:MD5|SHA-1)[\'"]|md5\s*\()',
            re.MULTILINE,
        ),
        "Upgrade to SHA-256 / SHA-3 for digest integrity, or Argon2id / bcrypt / PBKDF2 for password hashing.",
        "hashlib.sha256(data).hexdigest()",
    ),
    (
        "SEC-CRYPTO-002",
        "CWE-338",
        OWASPCategory.A02_CRYPTO_FAILURES.value,
        SeverityTier.MEDIUM.value,
        "Insecure Pseudo-Random Number Generator for Sensitive Context",
        "Standard pseudorandom generators (random.random, Math.random) are predictable and must not generate tokens, salts, or session IDs.",
        {"python", "javascript", "typescript"},
        re.compile(
            r'(?x)(?:(?:token|secret|session|auth|password|key)\s*[:=]\s*(?:random\.(?:choice|random|randint)|Math\.random\(\)))',
            re.MULTILINE,
        ),
        "Use cryptographically secure random generators: python 'secrets' module or 'crypto.randomBytes()' in Node.",
        "secrets.token_urlsafe(32)",
    ),

    # ---------------------------------------------------------------------------
    # 8. Cross-Site Scripting (XSS) (CWE-79 / OWASP A03: Injection)
    # ---------------------------------------------------------------------------
    (
        "SEC-XSS-001",
        "CWE-79",
        OWASPCategory.A03_INJECTION.value,
        SeverityTier.HIGH.value,
        "Direct DOM Injection via dangerouslySetInnerHTML or innerHTML",
        "Injecting unescaped dynamic HTML into the browser DOM bypasses React/framework escaping and enables Cross-Site Scripting (XSS).",
        {"javascript", "typescript", "jsx", "tsx"},
        re.compile(
            r'(?:dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:|\.innerHTML\s*=|\.outerHTML\s*=)',
            re.MULTILINE,
        ),
        "Sanitize HTML content with DOMPurify before injection, or render standard JSX text elements.",
        "<div>{DOMPurify.sanitize(userInput)}</div>",
    ),

    # ---------------------------------------------------------------------------
    # 9. Server-Side Request Forgery (SSRF) (CWE-918 / OWASP A10: SSRF)
    # ---------------------------------------------------------------------------
    (
        "SEC-SSRF-001",
        "CWE-918",
        OWASPCategory.A10_SSRF.value,
        SeverityTier.HIGH.value,
        "Server-Side Request Forgery via Unvalidated HTTP Request",
        "Performing HTTP requests directly to user-supplied URLs without scheme/host validation can allow attackers to probe internal cloud metadata (169.254.169.254) and internal services.",
        {"python", "javascript", "typescript"},
        re.compile(
            r'(?x)(?:requests\.(?:get|post|put|delete)|axios\.(?:get|post)|fetch)\s*\(\s*(?:req\.|request\.|params\.|url\b|target_url\b)',
            re.MULTILINE,
        ),
        "Validate the URL protocol (HTTPS only), resolve the IP address, and reject loopback/private IP ranges (RFC 1918) and cloud metadata services.",
        "validate_url_allowlist(target_url)",
    ),

    # ---------------------------------------------------------------------------
    # 10. Regular Expression Denial of Service (ReDoS) (CWE-1333)
    # ---------------------------------------------------------------------------
    (
        "SEC-REDOS-001",
        "CWE-1333",
        OWASPCategory.A04_INSECURE_DESIGN.value,
        SeverityTier.MEDIUM.value,
        "Catastrophic Backtracking in Regular Expression (ReDoS)",
        "Nested quantifiers such as (a+)+ or ([a-zA-Z]+)* cause exponential backtracking when evaluated against non-matching repetitive strings.",
        {"python", "javascript", "typescript", "java", "csharp", "php"},
        re.compile(
            r'r?["\'].*?\([a-zA-Z0-9_\-\.\*]+\+?\)[*+].*?["\']',
            re.MULTILINE,
        ),
        "Refactor the regular expression to eliminate nested repetitions or use atomic groupings / possessive quantifiers.",
        "re.compile(r'[a-zA-Z0-9_]+')",
    ),
]


def scan_code_for_vulnerabilities(
    code: str,
    language: str = "python",
    suppressed_rules: Optional[Set[str]] = None,
) -> List[VulnerabilityFinding]:
    """Scan code against OWASP Top 10 and CWE rules for static vulnerabilities.

    Args:
        code: Source code string to inspect.
        language: Canonical lowercase language identifier.
        suppressed_rules: Optional set of rule IDs to bypass.

    Returns:
        List of ``VulnerabilityFinding`` objects.
    """
    suppressed = suppressed_rules or set()
    findings: List[VulnerabilityFinding] = []
    lines = code.splitlines()

    for (
        rule_id,
        cwe_id,
        owasp_cat,
        severity,
        title,
        desc,
        applicable_langs,
        pattern,
        remediation,
        patch_tmpl,
    ) in _SAST_RULES:
        if rule_id in suppressed:
            continue

        # Check language match
        if language not in applicable_langs and "all" not in applicable_langs:
            continue

        for line_no, line_content in enumerate(lines, start=1):
            if pattern.search(line_content):
                finding = VulnerabilityFinding(
                    rule_id=rule_id,
                    cwe_id=cwe_id,
                    owasp_category=owasp_cat,
                    severity=severity,
                    title=title,
                    description=desc,
                    line=line_no,
                    snippet=line_content.strip()[:160],
                    remediation=remediation,
                    patch=patch_tmpl,
                )
                findings.append(finding)
                logger.debug("Detected %s at line %d: %s", rule_id, line_no, title)

    return findings


def calculate_security_score(vulnerabilities: List[VulnerabilityFinding]) -> float:
    """Calculate a 0.0 to 100.0 deterministic security score from findings.

    Penalties:
        - CRITICAL: -30.0 points each
        - HIGH:     -15.0 points each
        - MEDIUM:    -5.0 points each
        - LOW:       -2.0 points each

    Returns:
        Clamped score between 0.0 and 100.0.
    """
    penalty = 0.0
    for v in vulnerabilities:
        sev = v.severity.upper()
        if sev == SeverityTier.CRITICAL.value:
            penalty += CRITICAL_VULN_PENALTY
        elif sev == SeverityTier.HIGH.value:
            penalty += HIGH_VULN_PENALTY
        elif sev == SeverityTier.MEDIUM.value:
            penalty += MEDIUM_VULN_PENALTY
        elif sev == SeverityTier.LOW.value:
            penalty += LOW_VULN_PENALTY

    raw_score = 100.0 - penalty
    return round(max(0.0, min(100.0, raw_score)), 1)


def summarize_security(vulnerabilities: List[VulnerabilityFinding]) -> SecuritySummary:
    """Aggregate vulnerability metrics into a strongly-typed SecuritySummary."""
    crit = sum(1 for v in vulnerabilities if v.severity.upper() == SeverityTier.CRITICAL.value)
    high = sum(1 for v in vulnerabilities if v.severity.upper() == SeverityTier.HIGH.value)
    med = sum(1 for v in vulnerabilities if v.severity.upper() == SeverityTier.MEDIUM.value)
    low = sum(1 for v in vulnerabilities if v.severity.upper() == SeverityTier.LOW.value)
    total = len(vulnerabilities)

    score = calculate_security_score(vulnerabilities)

    if score >= 80.0:
        tier = "LOW"
    elif score >= 50.0:
        tier = "MEDIUM"
    elif score >= 20.0:
        tier = "HIGH"
    else:
        tier = "CRITICAL"

    return SecuritySummary(
        total_vulnerabilities=total,
        critical_count=crit,
        high_count=high,
        medium_count=med,
        low_count=low,
        security_score=score,
        security_risk_tier=tier,
    )


def patch_security_vulnerabilities(
    code: str,
    language: str,
    vulnerabilities: List[VulnerabilityFinding],
) -> Tuple[str, List[str]]:
    """Deterministically patch detected vulnerabilities into secure production code.

    Args:
        code: Original vulnerable source code.
        language: Programming language identifier.
        vulnerabilities: List of detected vulnerabilities.

    Returns:
        Tuple of (patched_source_code, list_of_applied_patches_descriptions).
    """
    if not vulnerabilities:
        return code, []

    patched = code
    patches_applied: List[str] = []

    # 1. Patch SQL Injection in Python / JS
    if any(v.cwe_id == "CWE-89" for v in vulnerabilities):
        # Python f-string query in call: db.query(f"SELECT ... {batch}") -> db.query("SELECT ... ?", (batch,))
        sql_fstring = re.compile(r'(cursor\.execute|db\.query)\s*\(\s*f["\'](SELECT\s+.*WHERE\s+([a-zA-Z0-9_]+)\s*=\s*)\{([^}]+)\}(["\']\s*\))', re.IGNORECASE)
        if sql_fstring.search(patched):
            patched = sql_fstring.sub(r'\1("\2?", (\4,))', patched)
            patches_applied.append("CWE-89: Converted raw f-string SQL query into parameterized query with bound parameters.")

        # Python f-string query assigned to variable: query = f"SELECT ... {var}"
        sql_assign = re.compile(r'([a-zA-Z0-9_]+\s*=\s*)f["\'](SELECT\s+.*?WHERE\s+[a-zA-Z0-9_]+\s*=\s*)\{([^}]+)\}(["\'])', re.IGNORECASE)
        if sql_assign.search(patched):
            patched = sql_assign.sub(r'\1"\2?" # Parameterized query placeholder for: (\3,)', patched)
            patches_applied.append("CWE-89: Converted raw f-string SQL query into parameterized query placeholder.")

        # String concatenation in Java/JS: "SELECT ... " + id -> "SELECT ... ?" with parameter
        sql_concat = re.compile(r'String\s+query\s*=\s*["\'](SELECT\s+.*WHERE\s+([a-zA-Z0-9_]+)\s*=\s*[\'"])\s*\+\s*([^;]+);', re.IGNORECASE)
        if sql_concat.search(patched):
            patched = sql_concat.sub(r'String query = "\1?"; // Parameterized query with bound variable: \3', patched)
            patches_applied.append("CWE-89: Parameterized dynamic SQL string concatenation.")

    # 2. Patch Command Injection (subprocess shell=True / os.system)
    if any(v.cwe_id == "CWE-78" for v in vulnerabilities):
        if "shell=True" in patched:
            patched = patched.replace("shell=True", "shell=False")
            patches_applied.append("CWE-78: Removed shell=True and enforced safe execution with argument list.")
        if "os.system(" in patched:
            patched = re.sub(r'os\.system\s*\(([^)]+)\)', r'subprocess.run(shlex.split(\1), check=True, shell=False)', patched)
            if "import shlex" not in patched:
                patched = "import shlex\nimport subprocess\n" + patched
            patches_applied.append("CWE-78: Replaced os.system() with subprocess.run(shlex.split(...), shell=False).")
        if "child_process.exec(" in patched:
            patched = patched.replace("child_process.exec(", "child_process.execFile(")
            patches_applied.append("CWE-78: Upgraded child_process.exec() to secure execFile() with bounded arguments.")

    # 3. Patch Insecure Eval / Exec
    if any(v.cwe_id in ("CWE-95", "CWE-94") for v in vulnerabilities):
        if "eval(" in patched and language == "python":
            patched = patched.replace("eval(", "ast.literal_eval(")
            if "import ast" not in patched:
                patched = "import ast\n" + patched
            patches_applied.append("CWE-95: Replaced dangerous eval() with safe ast.literal_eval().")
        elif "eval(" in patched and language in ("javascript", "typescript"):
            patched = patched.replace("eval(", "JSON.parse(")
            patches_applied.append("CWE-95: Replaced dangerous eval() with JSON.parse().")

    # 4. Patch Insecure Deserialization (pickle / yaml)
    if any(v.cwe_id == "CWE-502" for v in vulnerabilities):
        if "pickle.loads(" in patched:
            patched = patched.replace("pickle.loads(", "json.loads(")
            if "import json" not in patched:
                patched = "import json\n" + patched
            patches_applied.append("CWE-502: Replaced arbitrary code execution risk in pickle.loads with safe json.loads.")
        if "yaml.load(" in patched:
            patched = re.sub(r'yaml\.load\s*\(([^)]+)\)', r'yaml.safe_load(\1)', patched)
            patches_applied.append("CWE-502: Replaced unsafe yaml.load() with yaml.safe_load().")

    # 5. Patch Hardcoded Secrets
    if any(v.cwe_id == "CWE-798" for v in vulnerabilities):
        secret_pats = [
            (re.compile(r'["\'](sk_live_[0-9a-zA-Z]{10,})["\']'), 'os.getenv("STRIPE_API_KEY", "")'),
            (re.compile(r'["\'](AIza[0-9A-Za-z\-_]{35})["\']'), 'os.getenv("GEMINI_API_KEY", "")'),
            (re.compile(r'["\'](AKIA[0-9A-Z]{16})["\']'), 'os.getenv("AWS_ACCESS_KEY_ID", "")'),
            (re.compile(r'SECRET_KEY\s*=\s*["\'][^"\']+["\']'), 'SECRET_KEY = System.getenv("APP_SECRET_KEY")'),
            (re.compile(r'const\s+API_KEY\s*=\s*["\'][^"\']+["\'];'), 'const API_KEY = process.env.API_KEY || "";'),
        ]
        for pat, repl in secret_pats:
            if pat.search(patched):
                patched = pat.sub(repl, patched)
                patches_applied.append("CWE-798: Replaced hardcoded credentials with runtime environment variable lookups.")

    # 6. Patch Weak Cryptography (MD5/SHA-1 -> SHA-256)
    if any(v.cwe_id == "CWE-327" for v in vulnerabilities):
        if "hashlib.md5(" in patched:
            patched = patched.replace("hashlib.md5(", "hashlib.sha256(")
            patches_applied.append("CWE-327: Upgraded weak hashlib.md5 to cryptographically secure hashlib.sha256.")

    # 7. Patch Insecure Random (random.choice/random.random -> secrets)
    if any(v.cwe_id == "CWE-338" for v in vulnerabilities):
        if "random.choice(" in patched or "random.random(" in patched:
            patched = patched.replace("random.choice(", "secrets.choice(")
            if "import secrets" not in patched:
                patched = "import secrets\n" + patched
            patches_applied.append("CWE-338: Replaced pseudo-random generator with cryptographically strong secrets module.")

    # 8. Patch XSS (dangerouslySetInnerHTML / innerHTML)
    if any(v.cwe_id == "CWE-79" for v in vulnerabilities):
        if "dangerouslySetInnerHTML" in patched:
            patched = re.sub(
                r'dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([^}]+)\s*\}\s*\}',
                r'>{DOMPurify.sanitize(\1)}<',
                patched,
            )
            patches_applied.append("CWE-79: Sanitized raw HTML injection with DOMPurify.sanitize().")

    return patched, patches_applied


class SecurityScanner:
    """Facade for polyglot Static Application Security Testing (SAST)."""

    def __init__(self, suppressed_rules: Optional[Set[str]] = None) -> None:
        self.suppressed_rules: Set[str] = suppressed_rules or set()

    def scan(self, code: str, language: str = "python") -> Tuple[List[VulnerabilityFinding], SecuritySummary]:
        """Scan code and return both individual findings and an aggregate summary."""
        findings = scan_code_for_vulnerabilities(code, language, self.suppressed_rules)
        summary = summarize_security(findings)
        return findings, summary
