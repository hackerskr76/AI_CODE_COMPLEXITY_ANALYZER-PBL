"""Pydantic schema definitions for the AI Complexity & Security Analyzer.

Defines strongly-typed domain models for individual function metrics,
aggregate file analysis results, LLM semantic responses, hybrid health scores,
cache statistics, PII redaction telemetry, Big-O estimates, I/O bottlenecks,
architectural smells, SAST security vulnerabilities (OWASP/CWE), and automated
refactoring fixes with verified score deltas.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    """Enumeration of code risk severity levels."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SeverityTier(str, Enum):
    """SAST Security Vulnerability Severity Tiers."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class OWASPCategory(str, Enum):
    """OWASP Top 10 2021 Security Categories."""
    A01_BROKEN_ACCESS = "A01:2021-Broken Access Control"
    A02_CRYPTO_FAILURES = "A02:2021-Cryptographic Failures"
    A03_INJECTION = "A03:2021-Injection"
    A04_INSECURE_DESIGN = "A04:2021-Insecure Design"
    A05_SECURITY_MISCONFIG = "A05:2021-Security Misconfiguration"
    A06_VULNERABLE_COMPONENTS = "A06:2021-Vulnerable and Outdated Components"
    A07_AUTH_FAILURES = "A07:2021-Identification and Authentication Failures"
    A08_INTEGRITY_FAILURES = "A08:2021-Software and Data Integrity Failures"
    A09_LOGGING_FAILURES = "A09:2021-Security Logging and Monitoring Failures"
    A10_SSRF = "A10:2021-Server-Side Request Forgery"


class VulnerabilityFinding(BaseModel):
    """Detected Static Application Security Testing (SAST) vulnerability."""
    rule_id: str = Field(..., description="Unique rule identifier (e.g. SEC-SQLI-001)")
    cwe_id: str = Field(..., description="Common Weakness Enumeration ID (e.g. CWE-89)")
    owasp_category: str = Field(..., description="OWASP Top 10 category name")
    severity: str = Field(..., description="Severity level: CRITICAL, HIGH, MEDIUM, LOW")
    title: str = Field(..., description="Concise vulnerability title")
    description: str = Field(..., description="Detailed description of the vulnerability and exploit impact")
    line: int = Field(default=1, ge=1, description="Line number of detected flaw")
    snippet: str = Field(default="", description="Offending code excerpt")
    remediation: str = Field(default="", description="Remediation guidance")
    patch: Optional[str] = Field(default=None, description="Recommended hardened code patch")


class SecuritySummary(BaseModel):
    """Aggregate security statistics and calculated score for a scan."""
    total_vulnerabilities: int = Field(default=0, ge=0)
    critical_count: int = Field(default=0, ge=0)
    high_count: int = Field(default=0, ge=0)
    medium_count: int = Field(default=0, ge=0)
    low_count: int = Field(default=0, ge=0)
    security_score: float = Field(default=100.0, ge=0.0, le=100.0, description="Security score from 0 to 100")
    security_risk_tier: str = Field(default="LOW", description="LOW, MEDIUM, HIGH, or CRITICAL")


class FunctionMetric(BaseModel):
    """Metrics captured for a single function or method."""
    name: str = Field(..., description="Fully qualified function/method name")
    start_line: int = Field(..., ge=1, description="1-based start line number")
    end_line: int = Field(..., ge=1, description="1-based end line number")
    cyclomatic_complexity: int = Field(default=1, ge=1, description="McCabe cyclomatic complexity")
    cognitive_complexity: int = Field(default=0, ge=0, description="Cognitive complexity score")


class LLMAnalysisResponse(BaseModel):
    """Structured response from the LLM analysis layer."""
    maintainability_score: int = Field(
        ..., ge=0, le=100,
        description="Score from 0 to 100 on code maintainability",
    )
    risk_level: str = Field(..., description="LOW, MEDIUM, HIGH, or CRITICAL risk")
    summary: str = Field(..., description="High-level overview of code structure")
    suggestions: List[str] = Field(
        default_factory=list,
        description="Actionable refactoring recommendations",
    )


class HybridScoreResult(BaseModel):
    """Result of the weighted hybrid scoring computation."""
    composite_score: float = Field(
        ..., ge=0.0, le=100.0,
        description="Normalised 0–100 health score (100 = perfect)",
    )
    cyclomatic: int = Field(..., ge=0)
    cognitive: int = Field(..., ge=0)
    llm_maintainability: int = Field(..., ge=0, le=100)
    risk_category: str = Field(..., description="LOW, MEDIUM, HIGH, or CRITICAL")


class RedactionSummary(BaseModel):
    """Telemetry detailing PII and credential redaction results."""
    total_redacted: int = Field(default=0, ge=0, description="Total count of redacted secrets")
    categories: Dict[str, int] = Field(
        default_factory=dict,
        description="Breakdown of redacted secrets by category",
    )


class CacheStats(BaseModel):
    """Telemetry tracking cache operations and efficiency."""
    hits: int = Field(default=0, ge=0)
    misses: int = Field(default=0, ge=0)
    sets: int = Field(default=0, ge=0)
    total_requests: int = Field(default=0, ge=0)
    hit_rate_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    database_entries: int = Field(default=0, ge=0)


class BigOEstimate(BaseModel):
    """Estimated asymptotic computational complexity."""
    time_complexity: str = Field(..., description="Estimated Big-O time complexity (e.g., O(1), O(n), O(n²), O(2^n))")
    space_complexity: str = Field(default="O(1)", description="Estimated auxiliary space complexity")
    reasoning: str = Field(..., description="Justification based on loops and recursion depth")


class IOBottleneck(BaseModel):
    """Detected I/O or database bottleneck (e.g., N+1 query, sync HTTP in loop)."""
    bottleneck_type: str = Field(..., description="Category: N+1 Database Query, Synchronous HTTP in Loop, Unbatched I/O")
    description: str = Field(..., description="Detailed explanation of the bottleneck")
    line: int = Field(default=1, ge=1, description="Line number of detected bottleneck")
    call_name: str = Field(..., description="Offending function or method call")
    severity: str = Field(default="HIGH", description="Severity: CRITICAL, HIGH, MEDIUM, LOW")


class ArchitecturalSmell(BaseModel):
    """Detected SOLID or architectural code smell."""
    smell_type: str = Field(..., description="Category: God Class, Long Parameter List, Monolithic Function, Deep Coupling")
    description: str = Field(..., description="Detailed explanation of the violation")
    entity_name: str = Field(..., description="Class or function exhibiting the smell")
    line: int = Field(default=1, ge=1, description="Line number where smell begins")
    severity: str = Field(default="MEDIUM", description="Severity: HIGH, MEDIUM, LOW")


class AutoFixResult(BaseModel):
    """Result of automated code refactoring and verified AST score boost."""
    refactored_code: str = Field(..., description="Complete refactored source code")
    mocked_stub: Optional[str] = Field(default=None, description="Optional mocked dependency stub for detected I/O calls")
    original_score: float = Field(..., ge=0.0, le=100.0, description="Health score before fix")
    projected_score: float = Field(..., ge=0.0, le=100.0, description="Deterministically verified health score after fix")
    score_delta: float = Field(..., description="Verified score improvement (projected - original)")
    original_metrics: Dict[str, Any] = Field(default_factory=dict, description="Pre-fix metrics")
    fixed_metrics: Dict[str, Any] = Field(default_factory=dict, description="Post-fix verified metrics")
    improvements: List[str] = Field(default_factory=list, description="List of applied structural optimizations")
    vulnerabilities_before: int = Field(default=0, ge=0, description="Vulnerability count before patch")
    vulnerabilities_after: int = Field(default=0, ge=0, description="Vulnerability count after patch")
    security_score_before: float = Field(default=100.0, ge=0.0, le=100.0, description="Security score before patch")
    security_score_after: float = Field(default=100.0, ge=0.0, le=100.0, description="Security score after patch")
    security_score_delta: float = Field(default=0.0, description="Security score delta (+boost)")
    security_patches_applied: List[str] = Field(default_factory=list, description="Security patches applied")


class FileAnalysisResult(BaseModel):
    """Aggregate analysis result for one source file or code snippet."""
    file_path: str = Field(..., description="Absolute or relative path to the file")
    language: str = Field(default="python", description="Detected or configured programming language")
    total_lines: int = Field(..., ge=0, description="Total source lines of code")
    code_lines: int = Field(default=0, ge=0, description="Logical source lines excluding blanks and comments")
    comment_lines: int = Field(default=0, ge=0, description="Number of comment lines")
    comment_density: float = Field(default=0.0, ge=0.0, le=100.0, description="Comment density percentage")
    max_nesting_depth: int = Field(default=0, ge=0, description="Maximum nesting depth observed")
    functions: List[FunctionMetric] = Field(default_factory=list)
    overall_score: float = Field(default=100.0, ge=0.0, le=100.0)
    cyclomatic_complexity: int = Field(default=1, ge=0)
    cognitive_complexity: int = Field(default=0, ge=0)
    risk_category: str = Field(default="LOW")
    sanitized: bool = Field(default=False)
    ai_enabled: bool = Field(default=False)
    llm_response: Optional[LLMAnalysisResponse] = None
    hybrid_result: Optional[HybridScoreResult] = None
    cache_hit: bool = Field(default=False)
    redaction_summary: Optional[RedactionSummary] = None
    big_o: Optional[BigOEstimate] = None
    smells: List[ArchitecturalSmell] = Field(default_factory=list)
    io_bottlenecks: List[IOBottleneck] = Field(default_factory=list)
    autofix: Optional[AutoFixResult] = None
    vulnerabilities: List[VulnerabilityFinding] = Field(default_factory=list, description="SAST vulnerability findings")
    security_summary: Optional[SecuritySummary] = None
    security_score: float = Field(default=100.0, ge=0.0, le=100.0, description="Dedicated Security Score 0-100")
    security_risk_tier: str = Field(default="LOW", description="LOW, MEDIUM, HIGH, or CRITICAL")
