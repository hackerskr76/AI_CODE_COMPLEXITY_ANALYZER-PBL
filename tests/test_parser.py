"""Unit tests for the Python AST / Tree-sitter function extraction parser."""

from src.analyzer.parsers.tree_sitter_parser import (
    TreeSitterPythonParser,
    extract_function_metrics,
)

def test_extract_function_metrics():
    code = """
class Calculator:
    def add(self, a, b):
        return a + b

    def divide(self, a, b):
        if b == 0:
            raise ValueError("Division by zero")
        return a / b

def standalone(x):
    for i in range(x):
        if i % 2 == 0:
            print(i)
"""
    funcs = extract_function_metrics(code)
    func_names = [f.name for f in funcs]

    assert "Calculator.add" in func_names
    assert "Calculator.divide" in func_names
    assert "standalone" in func_names

    # Verify complexity calculated per function
    divide_fn = next(f for f in funcs if f.name == "Calculator.divide")
    assert divide_fn.cyclomatic_complexity == 2

    standalone_fn = next(f for f in funcs if f.name == "standalone")
    assert standalone_fn.cognitive_complexity >= 2

def test_tree_sitter_parser_instantiation():
    parser = TreeSitterPythonParser()
    # Parser should initialize cleanly
    tree = parser.parse_code("def foo(): return 42")
    if parser.is_available:
        assert tree is not None

