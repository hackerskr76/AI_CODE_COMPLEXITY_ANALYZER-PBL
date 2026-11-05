"""Tree-sitter and AST parser for extracting function-level metrics across languages.

Supports extraction of function and method definitions along with their line ranges,
cyclomatic complexity, and cognitive complexity.
"""

from __future__ import annotations

import ast
import logging
import textwrap
from typing import List, Optional

from src.analyzer.metrics.cognitive import calculate_cognitive_complexity
from src.analyzer.metrics.cyclomatic import calculate_cyclomatic_complexity
from src.analyzer.metrics.polyglot import extract_polyglot_functions
from src.analyzer.schemas import FunctionMetric

logger = logging.getLogger(__name__)

# Check if Tree-sitter is installed and functional
_TREE_SITTER_AVAILABLE = False
try:
    import tree_sitter
    import tree_sitter_python
    _TREE_SITTER_AVAILABLE = True
except ImportError:
    _TREE_SITTER_AVAILABLE = False


class PythonFunctionExtractor(ast.NodeVisitor):
    """AST visitor that extracts function-level complexity metrics for Python code."""

    def __init__(self, raw_code: str) -> None:
        self.raw_code = raw_code
        self.code_lines = raw_code.splitlines()
        self.functions: List[FunctionMetric] = []
        self._scope_stack: List[str] = []

    def _extract_snippet(self, start_line: int, end_line: int) -> str:
        """Extract lines of code between 1-based start and end line numbers."""
        raw = "\n".join(self.code_lines[start_line - 1 : end_line])
        return textwrap.dedent(raw)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Track class scope for method naming."""
        self._scope_stack.append(node.name)
        self.generic_visit(node)
        self._scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Record function or method metric."""
        self._handle_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Record async function or method metric."""
        self._handle_function(node)

    def _handle_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Calculate metrics for a function node."""
        full_name = ".".join(self._scope_stack + [node.name]) if self._scope_stack else node.name
        start_line = node.lineno
        end_line = getattr(node, "end_lineno", node.lineno)

        func_code = self._extract_snippet(start_line, end_line)
        cyclo = calculate_cyclomatic_complexity(func_code, language="python")
        cog = calculate_cognitive_complexity(func_code, language="python")

        metric = FunctionMetric(
            name=full_name,
            start_line=start_line,
            end_line=end_line,
            cyclomatic_complexity=cyclo,
            cognitive_complexity=cog,
        )
        self.functions.append(metric)

        # Recurse into nested functions
        self._scope_stack.append(node.name)
        self.generic_visit(node)
        self._scope_stack.pop()


def extract_function_metrics(code_str: str, language: str = "python") -> List[FunctionMetric]:
    """Extract individual function metrics from a Python or polyglot source string.

    Args:
        code_str: Source code.
        language: Programming language identifier.

    Returns:
        List of ``FunctionMetric`` instances describing functions and methods found.
    """
    if language.lower() == "python":
        try:
            tree = ast.parse(code_str)
            extractor = PythonFunctionExtractor(code_str)
            extractor.visit(tree)
            return extractor.functions
        except SyntaxError as exc:
            logger.debug("Python AST parse failed (%s); using polyglot extractor", exc)
            return extract_polyglot_functions(code_str, language="python")

    return extract_polyglot_functions(code_str, language=language)


class TreeSitterPythonParser:
    """Tree-sitter parser for Python source code with fallback to standard AST."""

    def __init__(self) -> None:
        self.is_available = _TREE_SITTER_AVAILABLE
        self._parser: Optional[object] = None
        if self.is_available:
            try:
                lang = tree_sitter.Language(tree_sitter_python.language())
                self._parser = tree_sitter.Parser(lang)
            except Exception as exc:
                logger.warning("Failed to initialize tree-sitter parser: %s", exc)
                self.is_available = False

    def parse_code(self, code_str: str):
        """Parse source code string into a Tree-sitter AST.

        Returns:
            Tree object if tree-sitter is available and functional, else None.
        """
        if not self.is_available or self._parser is None:
            return None
        try:
            return self._parser.parse(code_str.encode("utf-8"))
        except Exception as exc:
            logger.error("Tree-sitter parse error: %s", exc)
            return None

    def extract_functions(self, code_str: str, language: str = "python") -> List[FunctionMetric]:
        """Extract functions using AST or polyglot extractor."""
        return extract_function_metrics(code_str, language=language)
