"""Cognitive complexity calculator using Python's ``ast`` module and polyglot engine.

Cognitive complexity rewards linear flow and penalises structural nesting;
each nesting increment increases the comprehension penalty.
"""

from __future__ import annotations

import ast
import logging

from src.analyzer.metrics.polyglot import calculate_polyglot_cognitive

logger = logging.getLogger(__name__)


class CognitiveComplexityVisitor(ast.NodeVisitor):
    """AST visitor that accumulates a cognitive complexity score for Python code."""

    def __init__(self) -> None:
        self.complexity: int = 0
        self.nesting_level: int = 0

    def _visit_nesting_node(self, node: ast.AST) -> None:
        """Handle any node that introduces structural + nesting cost."""
        self.complexity += 1 + self.nesting_level
        self.nesting_level += 1
        self.generic_visit(node)
        self.nesting_level -= 1

    def visit_If(self, node: ast.If) -> None:
        self._visit_nesting_node(node)

    def visit_For(self, node: ast.For) -> None:
        self._visit_nesting_node(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._visit_nesting_node(node)

    def visit_While(self, node: ast.While) -> None:
        self._visit_nesting_node(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        self._visit_nesting_node(node)

    def visit_With(self, node: ast.With) -> None:
        self._visit_nesting_node(node)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self._visit_nesting_node(node)


def calculate_cognitive_complexity(code_str: str, language: str = "python") -> int:
    """Return the cognitive complexity score for a Python or polyglot code snippet.

    Args:
        code_str: Raw or sanitised source code.
        language: Programming language identifier. Defaults to 'python'.

    Returns:
        Non-negative integer cognitive complexity score.
    """
    if language.lower() == "python":
        try:
            tree = ast.parse(code_str)
            visitor = CognitiveComplexityVisitor()
            visitor.visit(tree)
            return visitor.complexity
        except SyntaxError:
            logger.debug("Python AST SyntaxError; falling back to polyglot cognitive engine")
            return calculate_polyglot_cognitive(code_str, language="python")

    return calculate_polyglot_cognitive(code_str, language=language)
