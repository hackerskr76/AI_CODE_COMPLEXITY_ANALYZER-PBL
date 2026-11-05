"""Cyclomatic (McCabe) complexity calculator using Python's ``ast`` module and polyglot engine.

Cyclomatic complexity = 1 + number of independent linear execution paths.
"""

from __future__ import annotations

import ast
import logging

from src.analyzer.metrics.polyglot import calculate_polyglot_cyclomatic

logger = logging.getLogger(__name__)


class CyclomaticVisitor(ast.NodeVisitor):
    """AST visitor that counts decision points for McCabe complexity in Python code."""

    def __init__(self) -> None:
        self.complexity: int = 1  # Base complexity

    def visit_If(self, node: ast.If) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_While(self, node: ast.While) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        self.complexity += 1
        self.generic_visit(node)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        self.complexity += len(node.values) - 1
        self.generic_visit(node)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        """Ternary conditional expressions (e.g. x if cond else y)."""
        self.complexity += 1
        self.generic_visit(node)

    def visit_Match(self, node: ast.Match) -> None:
        """Pattern matching statements (Python 3.10+)."""
        self.complexity += max(0, len(node.cases) - 1)
        self.generic_visit(node)


def calculate_cyclomatic_complexity(code_str: str, language: str = "python") -> int:
    """Return the McCabe cyclomatic complexity for a Python or polyglot code snippet.

    Args:
        code_str: Raw or sanitised source code.
        language: Programming language identifier. Defaults to 'python'.

    Returns:
        Positive integer complexity score (minimum 1).
    """
    if language.lower() == "python":
        try:
            tree = ast.parse(code_str)
            visitor = CyclomaticVisitor()
            visitor.visit(tree)
            return visitor.complexity
        except SyntaxError:
            logger.debug("Python AST SyntaxError; falling back to polyglot cyclomatic engine")
            return calculate_polyglot_cyclomatic(code_str, language="python")

    return calculate_polyglot_cyclomatic(code_str, language=language)
