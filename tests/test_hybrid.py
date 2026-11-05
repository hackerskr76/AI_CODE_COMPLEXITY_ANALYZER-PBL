from src.analyzer.metrics.hybrid import calculate_hybrid_score
from src.analyzer.schemas import LLMAnalysisResponse

def test_hybrid_score_calculation():
    mock_llm = LLMAnalysisResponse(
        maintainability_score=90,
        risk_level="LOW",
        summary="Clean implementation",
        suggestions=[]
    )

    # Low complexity code sample
    result = calculate_hybrid_score(cyclomatic=2, cognitive=1, llm_response=mock_llm)

    assert result.composite_score > 80.0
    assert result.risk_category == "LOW"
    assert result.cyclomatic == 2
    assert result.cognitive == 1

def test_hybrid_score_high_complexity():
    mock_llm = LLMAnalysisResponse(
        maintainability_score=40,
        risk_level="HIGH",
        summary="Highly nested implementation",
        suggestions=["Refactor deep loops"]
    )

    # High complexity code sample
    result = calculate_hybrid_score(cyclomatic=18, cognitive=22, llm_response=mock_llm)

    assert result.composite_score < 50.0
    assert result.risk_category == "HIGH"