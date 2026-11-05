"""Pytest configuration and shared fixtures for the AI Complexity Analyzer test suite."""

import pytest
from src.analyzer.cache.manager import CacheManager
from src.analyzer.privacy.sanitizer import CodeSanitizer
from src.analyzer.runner import AnalysisRunner


@pytest.fixture
def temp_cache(tmp_path):
    """Provide an isolated temporary CacheManager instance."""
    db_file = str(tmp_path / "temp_cache.db")
    return CacheManager(db_path=db_file)


@pytest.fixture
def sanitizer():
    """Provide a fresh CodeSanitizer instance."""
    return CodeSanitizer()


@pytest.fixture
def offline_runner(temp_cache):
    """Provide an AnalysisRunner instance configured for deterministic offline execution."""
    return AnalysisRunner(use_ai=False, sanitize=True, cache=temp_cache)


@pytest.fixture
def polyglot_samples():
    """Sample code snippets across multiple programming languages."""
    return {
        "python": "def add(a, b):\n    if a > 0 and b > 0:\n        return a + b\n    return 0\n",
        "javascript": "function calculate(x, y) {\n    if (x > 0 && y > 0) {\n        return x + y;\n    }\n    return 0;\n}",
        "java": "public class MathUtils {\n    public int compute(int a, int b) {\n        if (a > 0 && b > 0) return a + b;\n        return 0;\n    }\n}",
        "cpp": "#include <iostream>\nint compute(int a, int b) {\n    if (a > 0 && b > 0) {\n        return a + b;\n    }\n    return 0;\n}",
        "go": "package main\nfunc Compute(a, b int) int {\n    if a > 0 && b > 0 {\n        return a + b\n    }\n    return 0\n}",
        "rust": "pub fn compute(a: i32, b: i32) -> i32 {\n    if a > 0 && b > 0 {\n        a + b\n    } else {\n        0\n    }\n}",
    }

