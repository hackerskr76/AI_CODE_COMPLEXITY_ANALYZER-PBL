from src.analyzer.metrics.cyclomatic import calculate_cyclomatic_complexity
from src.analyzer.metrics.cognitive import calculate_cognitive_complexity
from src.analyzer.privacy.sanitizer import CodeSanitizer

def test_cyclomatic_complexity():
    code = "if a and b: pass"
    assert calculate_cyclomatic_complexity(code) == 3

def test_cognitive_complexity():
    code = """
for x in range(10):
    if x > 5:
        print(x)
"""
    # For (+1) + Nested If (+1 for if + 1 for nesting = +2) = 3
    assert calculate_cognitive_complexity(code) == 3

def test_sanitizer_redaction():
    sanitizer = CodeSanitizer()
    raw_code = 'key = "sk_live_secret123456789"'
    sanitized = sanitizer.sanitize(raw_code)
    assert "sk_live_secret123456789" not in sanitized
    assert "[REDACTED_TOKEN]" in sanitized