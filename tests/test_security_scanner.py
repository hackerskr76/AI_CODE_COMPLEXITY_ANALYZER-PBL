"""Comprehensive Security & Unit Tests for the Polyglot SAST & Auto-Patcher Engine."""

import json
from pathlib import Path
import pytest

from src.analyzer.runner import AnalysisRunner
from src.analyzer.schemas import SeverityTier
from src.analyzer.security.scanner import (
    SecurityScanner,
    calculate_security_score,
    patch_security_vulnerabilities,
    scan_code_for_vulnerabilities,
    summarize_security,
)
from src.ui.utils import generate_sarif_report


def test_sqli_detection_python():
    """Verify SQL injection detection in Python f-string queries (CWE-89)."""
    code = """
def fetch_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return db.query(query)
"""
    findings = scan_code_for_vulnerabilities(code, language="python")
    assert any(f.cwe_id == "CWE-89" for f in findings)
    assert any(f.severity == SeverityTier.CRITICAL.value for f in findings)


def test_sqli_detection_java():
    """Verify SQL injection detection in Java string concatenation (CWE-89)."""
    code = """
public void getUser(String userId) {
    String query = "SELECT * FROM users WHERE id = '" + userId + "'";
    stmt.executeQuery(query);
}
"""
    findings = scan_code_for_vulnerabilities(code, language="java")
    assert any(f.cwe_id == "CWE-89" for f in findings)


def test_command_injection_python():
    """Verify command injection detection in Python subprocess shell=True (CWE-78)."""
    code = """
import subprocess
def ping_host(host):
    subprocess.run(f"ping {host}", shell=True)
"""
    findings = scan_code_for_vulnerabilities(code, language="python")
    assert any(f.cwe_id == "CWE-78" for f in findings)
    assert any("shell=True" in f.snippet for f in findings)


def test_command_injection_node():
    """Verify command injection detection in Node.js child_process (CWE-78)."""
    code = """
const child_process = require('child_process');
function run(cmd) {
    child_process.exec(`echo ${cmd}`);
}
"""
    findings = scan_code_for_vulnerabilities(code, language="javascript")
    assert any(f.cwe_id == "CWE-78" for f in findings)


def test_command_injection_java():
    """Verify command injection detection in Java Runtime.getRuntime().exec() (CWE-78)."""
    code = """
public class Runner {
    public void execCmd(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }
}
"""
    findings = scan_code_for_vulnerabilities(code, language="java")
    assert any(f.cwe_id == "CWE-78" for f in findings)


def test_insecure_eval_python():
    """Verify insecure eval() code execution detection (CWE-95)."""
    code = """
def execute_dynamic(payload):
    result = eval(payload)
    return result
"""
    findings = scan_code_for_vulnerabilities(code, language="python")
    assert any(f.cwe_id == "CWE-95" for f in findings)
    assert any(f.severity == SeverityTier.CRITICAL.value for f in findings)


def test_insecure_deserialization_pickle():
    """Verify Python pickle deserialization detection (CWE-502)."""
    code = """
import pickle
def load_data(raw_bytes):
    return pickle.loads(raw_bytes)
"""
    findings = scan_code_for_vulnerabilities(code, language="python")
    assert any(f.cwe_id == "CWE-502" for f in findings)


def test_insecure_deserialization_yaml():
    """Verify unsafe YAML loading detection without SafeLoader (CWE-502)."""
    code = """
import yaml
def parse_config(stream):
    return yaml.load(stream)
"""
    findings = scan_code_for_vulnerabilities(code, language="python")
    assert any(f.cwe_id == "CWE-502" for f in findings)


def test_hardcoded_secrets_detection():
    """Verify hardcoded API key token detection (CWE-798)."""
    code = """
API_KEY = "sk_live_abcdef1234567890abcdef"
"""
    findings = scan_code_for_vulnerabilities(code, language="python")
    assert any(f.cwe_id == "CWE-798" for f in findings)


def test_private_key_detection():
    """Verify private cryptographic key block detection (CWE-798)."""
    code = """
KEY = \"\"\"
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Y1234567890abcdef...
-----END RSA PRIVATE KEY-----
\"\"\"
"""
    findings = scan_code_for_vulnerabilities(code, language="python")
    assert any(f.cwe_id == "CWE-798" for f in findings)


def test_weak_cryptography_md5():
    """Verify broken hash algorithm (MD5) detection (CWE-327)."""
    code = """
import hashlib
def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()
"""
    findings = scan_code_for_vulnerabilities(code, language="python")
    assert any(f.cwe_id == "CWE-327" for f in findings)


def test_insecure_random():
    """Verify pseudo-random generator detection for sensitive tokens (CWE-338)."""
    code = """
import random
def generate_auth_token():
    token = random.choice(["abc", "def", "ghi"])
    return token
"""
    findings = scan_code_for_vulnerabilities(code, language="python")
    assert any(f.cwe_id == "CWE-338" for f in findings)


def test_xss_detection_react():
    """Verify dangerouslySetInnerHTML XSS detection (CWE-79)."""
    code = """
function Display({ content }) {
    return <div dangerouslySetInnerHTML={{ __html: content }} />;
}
"""
    findings = scan_code_for_vulnerabilities(code, language="jsx")
    assert any(f.cwe_id == "CWE-79" for f in findings)


def test_path_traversal_detection():
    """Verify path traversal pattern detection (CWE-22)."""
    code = """
def read_user_file(req):
    filename = req.params.file
    with open("../uploads/" + filename) as f:
        return f.read()
"""
    findings = scan_code_for_vulnerabilities(code, language="python")
    assert any(f.cwe_id == "CWE-22" for f in findings)


def test_security_score_calculation():
    """Verify security scoring deductions and clamping."""
    # 0 findings -> 100%
    assert calculate_security_score([]) == 100.0

    # 1 critical finding (-30 pts)
    findings = scan_code_for_vulnerabilities("eval(payload)", language="python")
    score = calculate_security_score(findings)
    assert score == 70.0

    # Summary tier
    summary = summarize_security(findings)
    assert summary.total_vulnerabilities == 1
    assert summary.critical_count == 1
    assert summary.security_score == 70.0


def test_security_auto_patch():
    """Verify deterministic auto-patching of SQLi, eval, and hardcoded secrets."""
    vulnerable_code = """
def process(user_input, payload):
    api_key = "sk_live_1234567890abcdef"
    eval(payload)
    query = f"SELECT * FROM accounts WHERE id = {user_input}"
    return db.query(query)
"""
    orig_findings = scan_code_for_vulnerabilities(vulnerable_code, language="python")
    assert len(orig_findings) >= 2
    orig_score = calculate_security_score(orig_findings)

    patched_code, patches = patch_security_vulnerabilities(vulnerable_code, "python", orig_findings)
    assert len(patches) >= 2
    assert "ast.literal_eval" in patched_code
    assert "os.getenv" in patched_code

    # Verify that patched code has improved security score
    patched_findings = scan_code_for_vulnerabilities(patched_code, language="python")
    patched_score = calculate_security_score(patched_findings)
    assert patched_score > orig_score


def test_runner_sast_integration():
    """Verify AnalysisRunner integrates SAST scan and populates security summary."""
    runner = AnalysisRunner(use_ai=False, sanitize=True)
    code = """
def handler(cmd):
    import subprocess
    subprocess.run(f"echo {cmd}", shell=True)
"""
    result = runner.analyze_snippet(code, label="<test_sast>")
    assert len(result.vulnerabilities) > 0
    assert result.security_summary is not None
    assert result.security_score < 100.0
    assert result.autofix is not None
    assert result.autofix.security_score_after >= result.autofix.security_score_before


def test_runner_file_size_limit_guard(tmp_path, monkeypatch):
    """Verify that attempting to analyze an oversized file raises ValueError (CWE-400 DoS guard)."""
    import src.analyzer.runner as runner_mod

    # Set temporary low max file size for testing
    monkeypatch.setattr(runner_mod, "MAX_SCAN_FILE_SIZE_BYTES", 100)

    big_file = tmp_path / "big_file.py"
    big_file.write_text("x = 1\n" * 50)  # > 100 bytes

    runner = AnalysisRunner()
    with pytest.raises(ValueError, match="exceeds maximum allowed size"):
        runner.analyze_file(str(big_file))


def test_sarif_report_generation():
    """Verify standard SARIF 2.1.0 output formatting."""
    runner = AnalysisRunner(use_ai=False)
    code = "eval(userInput)"
    res = runner.analyze_snippet(code, label="test.py")

    sarif = generate_sarif_report([res])
    assert sarif["version"] == "2.1.0"
    assert "runs" in sarif
    assert len(sarif["runs"]) == 1
    assert len(sarif["runs"][0]["results"]) >= 1
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "SEC-EVAL-001" in rule_ids

