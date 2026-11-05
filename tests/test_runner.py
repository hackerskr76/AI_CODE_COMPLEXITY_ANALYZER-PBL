"""Unit tests for the AnalysisRunner facade."""

from pathlib import Path
from src.analyzer.cache.manager import CacheManager
from src.analyzer.runner import AnalysisRunner
from src.analyzer.schemas import FileAnalysisResult

def test_runner_analyze_snippet(tmp_path):
    db_file = str(tmp_path / "runner_test.db")
    cache = CacheManager(db_path=db_file)
    runner = AnalysisRunner(use_ai=True, sanitize=True, cache=cache)

    code = """
def sample_func(x):
    key = "sk_live_1234567890abcdef"
    if x > 10:
        return x * 2
    return x
"""
    result = runner.analyze_snippet(code, label="<test_snippet>")

    assert isinstance(result, FileAnalysisResult)
    assert result.file_path == "<test_snippet>"
    assert result.cyclomatic_complexity >= 2
    assert result.overall_score > 0
    assert result.sanitized is True
    assert result.ai_enabled is True
    assert result.llm_response is not None
    assert len(result.functions) == 1
    assert result.functions[0].name == "sample_func"

def test_runner_cache_hit_on_repeated_analysis(tmp_path):
    db_file = str(tmp_path / "runner_cache_test.db")
    cache = CacheManager(db_path=db_file)
    runner = AnalysisRunner(use_ai=True, sanitize=True, cache=cache)

    code = "def add(a, b): return a + b"

    # First call: cache miss
    res1 = runner.analyze_snippet(code)
    assert res1.cache_hit is False

    # Second call: cache hit
    res2 = runner.analyze_snippet(code)
    assert res2.cache_hit is True
    assert res2.overall_score == res1.overall_score

def test_runner_analyze_directory(tmp_path):
    # Create sample files
    f1 = tmp_path / "mod1.py"
    f1.write_text("def f(): pass\n", encoding="utf-8")
    
    f2 = tmp_path / "mod2.py"
    f2.write_text("def g(x):\n    if x: return 1\n    return 0\n", encoding="utf-8")

    runner = AnalysisRunner(use_ai=False, sanitize=False)
    results = runner.analyze_directory(str(tmp_path), recursive=False)

    assert len(results) == 2
    file_names = {Path(r.file_path).name for r in results}
    assert file_names == {"mod1.py", "mod2.py"}

