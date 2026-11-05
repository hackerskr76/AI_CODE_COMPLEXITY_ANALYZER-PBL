"""High-level polyglot analysis orchestrator for snippets, files, and repositories.

Provides the ``AnalysisRunner`` facade coordinating language detection,
PII/credential sanitization, AST/polyglot metrics, Big-O complexity estimation,
I/O & N+1 bottleneck checks, SOLID architectural smell audits, OWASP Top 10 SAST scanning,
path-traversal-safe file/directory traversal, deterministic auto-fixing with verified score deltas,
AI semantic evaluation, and SQLite caching.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Optional, Set

from src.analyzer.cache.manager import CacheManager
from src.analyzer.llm.client import BaseLLMClient, MockLLMClient
from src.analyzer.metrics.cognitive import calculate_cognitive_complexity
from src.analyzer.metrics.cyclomatic import calculate_cyclomatic_complexity
from src.analyzer.metrics.hybrid import calculate_hybrid_score
from src.analyzer.metrics.polyglot import (
    compute_polyglot_metrics,
    detect_architectural_smells,
    detect_io_bottlenecks,
    detect_language,
    estimate_big_o,
    generate_auto_fix,
    strip_comments_and_strings,
)
from src.analyzer.parsers.tree_sitter_parser import extract_function_metrics
from src.analyzer.privacy.sanitizer import CodeSanitizer
from src.analyzer.schemas import (
    FileAnalysisResult,
    FunctionMetric,
    HybridScoreResult,
    LLMAnalysisResponse,
)
from src.analyzer.security.scanner import (
    calculate_security_score,
    scan_code_for_vulnerabilities,
    summarize_security,
)
from src.config import (
    EXCLUDED_SCAN_DIRS,
    MAX_SCAN_FILE_SIZE_BYTES,
    SUPPORTED_EXTENSIONS,
)

logger = logging.getLogger(__name__)


class AnalysisRunner:
    """Universal polyglot analysis orchestrator.

    Coordinates code sanitization, metric calculation, Big-O estimation,
    I/O bottleneck and SOLID smell detection, SAST vulnerability scanning,
    auto-fix generation, LLM insights, caching, and quality/security gate assessment.

    Args:
        use_ai: Whether to perform LLM analysis (mock or live).
        sanitize: Whether to redact PII/credentials before analysis.
        llm_client: Custom LLM client; defaults to ``MockLLMClient``.
        cache: Custom cache manager; defaults to a standard ``CacheManager``.
        suppressed_rules: Optional set of rule IDs to suppress from checks.
    """

    def __init__(
        self,
        *,
        use_ai: bool = False,
        sanitize: bool = True,
        llm_client: Optional[BaseLLMClient] = None,
        cache: Optional[CacheManager] = None,
        suppressed_rules: Optional[Set[str]] = None,
    ) -> None:
        self.use_ai = use_ai
        self.sanitize = sanitize
        self.sanitizer = CodeSanitizer()
        self.llm_client: BaseLLMClient = llm_client or MockLLMClient()
        self.cache: CacheManager = cache or CacheManager()
        self.suppressed_rules: Set[str] = suppressed_rules or set()

    def analyze_snippet(
        self,
        code: str,
        *,
        label: str = "<snippet>",
        language: Optional[str] = None,
        suppressed_rules: Optional[Set[str]] = None,
    ) -> FileAnalysisResult:
        """Analyse a raw code string and return a populated ``FileAnalysisResult``.

        Args:
            code: Source code in any supported programming language.
            label: Display label used as file_path in the result.
            language: Optional explicit language override; auto-detected if None.
            suppressed_rules: Optional set of rules to mute during this analysis.

        Returns:
            A fully populated ``FileAnalysisResult`` with metrics and security findings.
        """
        active_suppressed = suppressed_rules if suppressed_rules is not None else self.suppressed_rules
        detected_lang = language or detect_language(code, label)

        if self.sanitize:
            working_code, redaction_summary = self.sanitizer.sanitize_with_summary(code)
        else:
            working_code = code
            redaction_summary = None

        # Compute polyglot structural metrics
        clean_code, total_lines, comment_lines = strip_comments_and_strings(working_code, detected_lang)
        code_lines = len([line for line in clean_code.splitlines() if line.strip()])
        comment_density = round((comment_lines / max(1, total_lines)) * 100.0, 1)

        # Calculate Cyclomatic & Cognitive metrics
        cyclo = calculate_cyclomatic_complexity(working_code, language=detected_lang)
        cog = calculate_cognitive_complexity(working_code, language=detected_lang)
        functions = extract_function_metrics(working_code, language=detected_lang)

        # Estimate maximum nesting depth
        max_nesting = 0
        nesting_tracker = 0
        if detected_lang != "python":
            for line in clean_code.splitlines():
                nesting_tracker += line.count("{") - line.count("}")
                if nesting_tracker > max_nesting:
                    max_nesting = nesting_tracker
                if nesting_tracker < 0:
                    nesting_tracker = 0
        else:
            for line in clean_code.splitlines():
                if line.strip():
                    spaces = len(line) - len(line.lstrip(" "))
                    depth = spaces // 4
                    if depth > max_nesting:
                        max_nesting = depth

        # Static Engines: Big-O, I/O bottlenecks, and SOLID smells
        big_o = estimate_big_o(working_code, detected_lang)
        io_bottlenecks = detect_io_bottlenecks(working_code, detected_lang, active_suppressed)
        smells = detect_architectural_smells(working_code, detected_lang, active_suppressed)

        # SAST Security Vulnerability Scanning (OWASP Top 10 & CWE)
        vulnerabilities = scan_code_for_vulnerabilities(code, detected_lang, active_suppressed)
        security_summary = summarize_security(vulnerabilities)

        result = FileAnalysisResult(
            file_path=label,
            language=detected_lang,
            total_lines=total_lines,
            code_lines=code_lines,
            comment_lines=comment_lines,
            comment_density=comment_density,
            max_nesting_depth=max_nesting,
            functions=functions,
            cyclomatic_complexity=cyclo,
            cognitive_complexity=cog,
            sanitized=self.sanitize,
            ai_enabled=self.use_ai,
            redaction_summary=redaction_summary,
            big_o=big_o,
            smells=smells,
            io_bottlenecks=io_bottlenecks,
            vulnerabilities=vulnerabilities,
            security_summary=security_summary,
            security_score=security_summary.security_score,
            security_risk_tier=security_summary.security_risk_tier,
        )

        if self.use_ai:
            cached = self.cache.get(working_code)
            if cached:
                llm_res = LLMAnalysisResponse(**cached)
                result.cache_hit = True
            else:
                llm_res = self.llm_client.analyze_code(working_code, language=detected_lang)
                self.cache.set(working_code, llm_res.model_dump(), language=detected_lang)
                result.cache_hit = False

            hybrid = calculate_hybrid_score(cyclo, cog, llm_res, vulnerabilities=vulnerabilities)
            result.llm_response = llm_res
            result.hybrid_result = hybrid
            result.overall_score = hybrid.composite_score
            result.risk_category = hybrid.risk_category
        else:
            hybrid = calculate_hybrid_score(cyclo, cog, vulnerabilities=vulnerabilities)
            result.overall_score = hybrid.composite_score
            result.risk_category = hybrid.risk_category

        # Generate deterministic Auto-Fix and Security Auto-Patch with verified score boost
        autofix = generate_auto_fix(
            code=code,
            language=detected_lang,
            original_cyclo=cyclo,
            original_cog=cog,
            original_score=result.overall_score,
            suppressed_rules=active_suppressed,
        )
        result.autofix = autofix

        return result

    def analyze_file(
        self,
        file_path: str,
        language: Optional[str] = None,
        suppressed_rules: Optional[Set[str]] = None,
    ) -> FileAnalysisResult:
        """Analyse a single source file across any supported programming language.

        Guards against Path Traversal (CWE-22) and Resource Exhaustion (CWE-400).

        Args:
            file_path: Path to the target source file.
            language: Optional explicit language override.
            suppressed_rules: Optional set of rules to mute.

        Returns:
            A ``FileAnalysisResult`` with metrics, smells, vulnerabilities, and auto-fix.

        Raises:
            FileNotFoundError: If *file_path* does not exist.
            ValueError: If file is not regular, exceeds size limits, or cannot be decoded.
        """
        path = Path(file_path).resolve()
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        if not path.is_file():
            raise ValueError(f"Path is not a regular file: {file_path}")

        # Check maximum file size limit (5MB default) to prevent DoS (CWE-400)
        try:
            file_size = path.stat().st_size
            if file_size > MAX_SCAN_FILE_SIZE_BYTES:
                raise ValueError(
                    f"File exceeds maximum allowed size ({file_size} > {MAX_SCAN_FILE_SIZE_BYTES} bytes): {file_path}"
                )
        except OSError as exc:
            raise ValueError(f"Unable to access file metadata for {file_path}: {exc}") from exc

        try:
            code = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            try:
                code = path.read_text(encoding="latin-1", errors="replace")
            except Exception as exc:
                raise ValueError(f"Unable to decode file {file_path}: {exc}") from exc

        return self.analyze_snippet(
            code,
            label=str(path),
            language=language,
            suppressed_rules=suppressed_rules,
        )

    def analyze_directory(
        self,
        directory: str,
        *,
        recursive: bool = True,
        extensions: Optional[Set[str]] = None,
        language_filter: Optional[str] = None,
        suppressed_rules: Optional[Set[str]] = None,
    ) -> List[FileAnalysisResult]:
        """Scan a directory for polyglot source files and analyse each one.

        Strictly enforces directory boundary resolution to prevent Symlink Traversal (CWE-59).

        Args:
            directory: Path to the target directory.
            recursive: Whether to search subdirectories recursively.
            extensions: Set of file extensions to include (e.g. {'.py', '.ts'}).
            language_filter: Optional language name to filter results (e.g. 'python').
            suppressed_rules: Optional set of rules to mute during scanning.

        Returns:
            A list of ``FileAnalysisResult`` instances.

        Raises:
            FileNotFoundError: If *directory* does not exist.
            NotADirectoryError: If *directory* is not a directory.
        """
        dir_path = Path(directory).resolve()
        if not dir_path.exists():
            raise FileNotFoundError(f"Directory not found: {directory}")
        if not dir_path.is_dir():
            raise NotADirectoryError(f"Not a directory: {directory}")

        target_exts = extensions or set(SUPPORTED_EXTENSIONS.keys())
        results: List[FileAnalysisResult] = []

        iterator = dir_path.rglob("*") if recursive else dir_path.glob("*")
        for item in sorted(iterator):
            try:
                resolved_item = item.resolve()
            except (OSError, RuntimeError):
                continue

            if not resolved_item.is_file():
                continue

            # Symlink Boundary Guard: Ensure the file stays strictly within target directory
            if not resolved_item.is_relative_to(dir_path):
                logger.warning("Skipping symlink resolving outside directory root: %s", item)
                continue

            if resolved_item.suffix.lower() not in target_exts:
                continue

            parts = set(resolved_item.parts)
            if parts.intersection(EXCLUDED_SCAN_DIRS):
                continue

            # DoS File Size Guard
            try:
                if resolved_item.stat().st_size > MAX_SCAN_FILE_SIZE_BYTES:
                    logger.warning("Skipping oversized file: %s", resolved_item)
                    continue
            except OSError:
                continue

            item_lang = SUPPORTED_EXTENSIONS.get(resolved_item.suffix.lower(), "python")
            if language_filter and language_filter.lower() != "all" and item_lang != language_filter.lower():
                continue

            try:
                result = self.analyze_file(str(resolved_item), language=item_lang, suppressed_rules=suppressed_rules)
                results.append(result)
                logger.debug("Analysed %s (%s)", resolved_item.name, item_lang)
            except Exception as exc:
                logger.warning("Skipping %s due to read/analysis error: %s", resolved_item, exc)

        logger.info("Directory scan completed: %d file(s) analysed in %s", len(results), directory)
        return results
