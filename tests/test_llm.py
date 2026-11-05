from src.analyzer.llm.client import MockLLMClient
from src.analyzer.schemas import LLMAnalysisResponse

def test_mock_llm_client():
    client = MockLLMClient()
    code = "def sample(): pass"
    result = client.analyze_code(code)
    
    assert isinstance(result, LLMAnalysisResponse)
    assert result.maintainability_score == 90
    assert result.risk_level == "LOW"
    assert len(result.suggestions) > 0