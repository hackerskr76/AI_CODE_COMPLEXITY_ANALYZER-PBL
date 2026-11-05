"""Weighted hybrid scoring engine combining AST/polyglot metrics, security SAST, and LLM analysis."""

from __future__ import annotations

import logging
from typing import List, Optional

from src.analyzer.schemas import (
    HybridScoreResult,
    LLMAnalysisResponse,
    RiskLevel,
    VulnerabilityFinding,
)
from src.config import (
    COGNITIVE_WEIGHT,
    CYCLOMATIC_WEIGHT,
    HEALTH_WEIGHT,
    LLM_WEIGHT,
    MAX_COGNITIVE_THRESHOLD,
    MAX_CYCLOMATIC_THRESHOLD,
    SECURITY_WEIGHT,
)

logger = logging.getLogger(__name__)


def _clamp(value: float, lo: float = 0.0, hi: float = 100.0) -> float:
    """Clamp *value* to the closed interval [lo, hi]."""
    return max(lo, min(hi, value))


def classify_risk_tier(score: float) -> str:
    """Classify a 0-100 composite health score into a standardized risk tier.

    Tiers:
        - 80.0 <= score <= 100.0: LOW risk (healthy, maintainable)
        - 50.0 <= score < 80.0:   MEDIUM risk (manageable, monitor)
        - 15.0 <= score < 50.0:   HIGH risk (refactoring recommended)
        - score < 15.0:           CRITICAL risk (severe technical debt)
    """
    if score >= 80.0:
        return RiskLevel.LOW.value
    if score >= 50.0:
        return RiskLevel.MEDIUM.value
    if score >= 15.0:
        return RiskLevel.HIGH.value
    return RiskLevel.CRITICAL.value


def calculate_hybrid_score(
    cyclomatic: int,
    cognitive: int,
    llm_response: Optional[LLMAnalysisResponse] = None,
    vulnerabilities: Optional[List[VulnerabilityFinding]] = None,
) -> HybridScoreResult:
    """Compute a weighted composite health score (0–100).

    Base health weights:
    - Cyclomatic complexity penalty  — 30 %
    - Cognitive complexity penalty   — 30 %
    - LLM maintainability score      — 40 %

    When *vulnerabilities* is provided, the score blends 60% Code Health and
    40% SAST Security Score.

    Args:
        cyclomatic: Cyclomatic (McCabe) complexity count.
        cognitive: Cognitive complexity count.
        llm_response: Optional structured LLM analysis response.
        vulnerabilities: Optional list of detected SAST vulnerabilities.

    Returns:
        A ``HybridScoreResult`` containing composite score, inputs, and risk tier.
    """
    llm_score: int = llm_response.maintainability_score if llm_response else 75

    cyclo_score = _clamp(100.0 - (cyclomatic / MAX_CYCLOMATIC_THRESHOLD) * 100.0)
    cog_score = _clamp(100.0 - (cognitive / MAX_COGNITIVE_THRESHOLD) * 100.0)

    health_score = (
        cyclo_score * CYCLOMATIC_WEIGHT
        + cog_score * COGNITIVE_WEIGHT
        + llm_score * LLM_WEIGHT
    )

    if vulnerabilities is not None:
        from src.analyzer.security.scanner import calculate_security_score
        sec_score = calculate_security_score(vulnerabilities)
        weighted = (health_score * HEALTH_WEIGHT) + (sec_score * SECURITY_WEIGHT)
    else:
        weighted = health_score

    final_score = round(_clamp(weighted), 2)
    risk_cat = classify_risk_tier(final_score)

    return HybridScoreResult(
        composite_score=final_score,
        cyclomatic=cyclomatic,
        cognitive=cognitive,
        llm_maintainability=llm_score,
        risk_category=risk_cat,
    )
