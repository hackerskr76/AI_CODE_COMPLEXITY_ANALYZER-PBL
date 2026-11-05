"""Verification script demonstrating polyglot complexity calculation and PII scrubbing."""

from src.analyzer.metrics.cyclomatic import calculate_cyclomatic_complexity
from src.analyzer.metrics.polyglot import detect_language
from src.analyzer.privacy.sanitizer import CodeSanitizer

sample_code = """
def connect_database():
    api_key = "sk_live_99218274912849120"
    db_ip = "192.168.1.50"
    admin_email = "dev@company.com"
    
    if api_key and db_ip:
        print("Connected")
    else:
        print("Failed")
"""

sanitizer = CodeSanitizer()
cleaned_code, summary = sanitizer.sanitize_with_summary(sample_code)
lang = detect_language(sample_code)
complexity = calculate_cyclomatic_complexity(cleaned_code, language=lang)

print("--- Cleaned Code Output ---")
print(cleaned_code)
print("---------------------------")
print(f"Detected Language: {lang}")
print(f"Redacted Secrets: {summary.total_redacted}")
print(f"Cyclomatic Complexity: {complexity}")
