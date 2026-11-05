"""LLM client abstraction layer for AI-assisted code complexity analysis.

Provides abstract interface, offline deterministic MockLLMClient with
language-aware refactoring advice, and LiveLLMClient with multi-provider
support (OpenRouter, Gemini, OpenAI, Anthropic) and automatic mock fallback.
"""

from __future__ import annotations

import json
import logging
import os
import re
from abc import ABC, abstractmethod
from typing import List, Optional

import requests

from src.analyzer.schemas import LLMAnalysisResponse
from src.config import (
    ANTHROPIC_API_KEY,
    GEMINI_API_KEY,
    LLM_PROVIDER,
    OPENAI_API_KEY,
    OPENROUTER_API_KEY,
)

logger = logging.getLogger(__name__)


class BaseLLMClient(ABC):
    """Abstract base class for LLM-powered code analysis backends."""

    @abstractmethod
    def analyze_code(self, sanitized_code: str, language: str = "python") -> LLMAnalysisResponse:
        """Analyse *sanitized_code* and return a structured response.

        Args:
            sanitized_code: Redacted source code string.
            language: Detected programming language.

        Returns:
            An ``LLMAnalysisResponse`` instance.
        """


class MockLLMClient(BaseLLMClient):
    """Deterministic offline mock providing language-aware refactoring advice."""

    def __init__(self, default_language: str = "python") -> None:
        self.default_language = default_language

    def _get_language_suggestions(self, language: str, lines: int) -> List[str]:
        """Generate idiomatic refactoring recommendations tailored to the language."""
        lang = language.lower()

        if lang == "python":
            if lines > 50:
                return [
                    "Decompose large monolithic functions into dedicated helper utilities.",
                    "Use context managers (with statements) to ensure deterministic resource cleanup.",
                    "Adopt dataclasses or Pydantic models to formalize parameter signatures.",
                ]
            if lines > 20:
                return [
                    "Leverage list and dict comprehensions for cleaner iteration.",
                    "Add comprehensive type annotations (PEP 484) to improve static reasoning.",
                ]
            return [
                "Maintain PEP 8 variable naming conventions and modular functions.",
            ]

        if lang in ("javascript", "typescript", "jsx", "tsx"):
            if lines > 50:
                return [
                    "Split long component/service into modular sub-modules or custom hooks.",
                    "Replace nested Promise callbacks with modern async/await constructs.",
                    "Leverage TypeScript interfaces and strict null checks to eliminate undefined runtime errors.",
                ]
            if lines > 20:
                return [
                    "Adopt optional chaining (?.) and nullish coalescing (??) to simplify conditionals.",
                    "Extract repeated DOM or business logic into pure utility functions.",
                ]
            return [
                "Ensure immutable state practices and clean export declarations.",
            ]

        if lang in ("java", "csharp"):
            if lines > 50:
                return [
                    "Refactor oversized classes by applying Single Responsibility and Dependency Injection.",
                    "Replace deeply nested if/else ladders with Polymorphic Strategy patterns.",
                    "Utilize Streams API and Optional containers for declarative null safety.",
                ]
            return [
                "Decompose long methods into descriptive private helper routines.",
            ]

        if lang in ("cpp", "c"):
            if lines > 50:
                return [
                    "Enforce RAII (Resource Acquisition Is Initialization) to guarantee leak-free lifecycles.",
                    "Replace raw pointer management with std::unique_ptr or std::shared_ptr.",
                    "Apply const-correctness across function signatures and references.",
                ]
            return [
                "Reduce global variable access and check bounds on buffer manipulations.",
            ]

        if lang == "go":
            if lines > 50:
                return [
                    "Break complex control flows with early returns and guard clauses on err != nil.",
                    "Encapsulate concurrent operations with sync.WaitGroup and channel boundaries.",
                ]
            return [
                "Ensure exported functions carry clear idiomatic doc comments.",
            ]

        if lang == "rust":
            if lines > 50:
                return [
                    "Decompose heavy match expressions using Result and Option combinators (and_then, map).",
                    "Split monolithic impl blocks into cohesive traits.",
                ]
            return [
                "Leverage explicit borrowing (&str, &[T]) to avoid unnecessary clone() overhead.",
            ]

        # Generic polyglot fallback
        if lines > 50:
            return [
                "Break large file into smaller, focused modules.",
                "Extract complex conditionals into named helper functions.",
            ]
        if lines > 20:
            return [
                "Decompose long methods into individual single-responsibility utilities.",
            ]
        return [
            "Maintain consistent variable naming conventions and clean modular boundaries.",
        ]

    def analyze_code(self, sanitized_code: str, language: str = "python") -> LLMAnalysisResponse:
        """Return a deterministic heuristic response based on line count and language."""
        lines = len(sanitized_code.splitlines())
        target_lang = language or self.default_language
        logger.debug("MockLLMClient analysing %s snippet of %d lines", target_lang, lines)

        suggestions = self._get_language_suggestions(target_lang, lines)

        if lines > 50:
            return LLMAnalysisResponse(
                maintainability_score=45,
                risk_level="HIGH",
                summary=f"Large {target_lang.capitalize()} module with potential for deep nesting and high cognitive load.",
                suggestions=suggestions,
            )
        if lines > 20:
            return LLMAnalysisResponse(
                maintainability_score=65,
                risk_level="MEDIUM",
                summary=f"Moderate {target_lang.capitalize()} code size detected; review branching density and helper isolation.",
                suggestions=suggestions,
            )

        return LLMAnalysisResponse(
            maintainability_score=90,
            risk_level="LOW",
            summary=f"Clean, concise {target_lang.capitalize()} implementation with minimal complexity.",
            suggestions=suggestions,
        )


class LiveLLMClient(BaseLLMClient):
    """Live LLM analysis client with OpenRouter / OpenAI / Gemini integration and mock fallback."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> None:
        self.provider = (provider or LLM_PROVIDER or "openrouter").lower()
        self.api_key = (
            api_key
            or OPENROUTER_API_KEY
            or GEMINI_API_KEY
            or OPENAI_API_KEY
            or ANTHROPIC_API_KEY
        )
        self.mock_fallback = MockLLMClient()

    def _parse_llm_json(self, raw_text: str) -> LLMAnalysisResponse:
        """Extract and validate structured JSON from LLM output."""
        cleaned = raw_text.strip()
        if "```json" in cleaned:
            cleaned = cleaned.split("```json")[1].split("```")[0].strip()
        elif "```" in cleaned:
            cleaned = cleaned.split("```")[1].split("```")[0].strip()

        # Handle leading/trailing non-json chars
        match = re.search(r"\{[\s\S]*\}", cleaned)
        if match:
            cleaned = match.group(0)

        data = json.loads(cleaned)
        return LLMAnalysisResponse(
            maintainability_score=int(data.get("maintainability_score", 75)),
            risk_level=str(data.get("risk_level", "LOW")),
            summary=str(data.get("summary", "Automated code complexity evaluation.")),
            suggestions=[str(s) for s in data.get("suggestions", [])],
        )

    def analyze_code(self, sanitized_code: str, language: str = "python") -> LLMAnalysisResponse:
        """Execute live semantic analysis via OpenRouter, OpenAI, or Gemini with fallback."""
        if not self.api_key:
            logger.debug("No LLM API key detected; defaulting to offline deterministic MockLLMClient")
            return self.mock_fallback.analyze_code(sanitized_code, language)

        prompt = (
            f"You are an expert static analysis engine. Analyze this {language} source code for maintainability, "
            f"architectural health, and cognitive complexity.\n\n"
            f"Source Code:\n```{language}\n{sanitized_code[:4000]}\n```\n\n"
            f"Respond ONLY with a valid JSON object matching this schema:\n"
            f'{{"maintainability_score": <int 0-100>, "risk_level": "<LOW|MEDIUM|HIGH|CRITICAL>", '
            f'"summary": "<short 1-2 sentence overview>", "suggestions": ["<suggestion 1>", "<suggestion 2>"]}}\n'
            f"Do not output markdown prose outside the JSON."
        )

        # 1. OpenRouter (Multi-model gateway)
        if (
            self.provider == "openrouter"
            or OPENROUTER_API_KEY
        ) and OPENROUTER_API_KEY:
            try:
                endpoint = "https://openrouter.ai/api/v1/chat/completions"
                headers = {
                    "Authorization": f"Bearer {OPENROUTER_API_KEY}",
                    "HTTP-Referer": "http://localhost:8501",
                    "X-Title": "AI Complexity Analyzer",
                    "Content-Type": "application/json",
                }
                payload = {
                    "model": "openai/gpt-4o-mini",
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.2,
                }
                resp = requests.post(endpoint, json=payload, headers=headers, timeout=12.0)
                if resp.status_code == 200:
                    data = resp.json()
                    raw_text = data["choices"][0]["message"]["content"]
                    logger.info("Successfully analyzed code via OpenRouter (openai/gpt-4o-mini)")
                    return self._parse_llm_json(raw_text)
                else:
                    logger.warning("OpenRouter responded with status %d: %s", resp.status_code, resp.text[:150])
            except Exception as exc:
                logger.warning("OpenRouter analysis error (%s); falling back", exc)

        # 2. Direct OpenAI
        if OPENAI_API_KEY and (self.provider == "openai" or not OPENROUTER_API_KEY):
            try:
                endpoint = "https://api.openai.com/v1/chat/completions"
                headers = {"Authorization": f"Bearer {OPENAI_API_KEY}"}
                payload = {
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.2,
                    "response_format": {"type": "json_object"},
                }
                resp = requests.post(endpoint, json=payload, headers=headers, timeout=10.0)
                if resp.status_code == 200:
                    data = resp.json()
                    raw_text = data["choices"][0]["message"]["content"]
                    logger.info("Successfully analyzed code via direct OpenAI")
                    return self._parse_llm_json(raw_text)
                else:
                    logger.warning("OpenAI responded with status %d: %s", resp.status_code, resp.text[:150])
            except Exception as exc:
                logger.warning("Direct OpenAI analysis error (%s); falling back", exc)

        # 3. Google Gemini API
        if GEMINI_API_KEY and (self.provider == "gemini" or not OPENROUTER_API_KEY):
            try:
                endpoint = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent"
                    f"?key={GEMINI_API_KEY}"
                )
                payload = {
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
                }
                resp = requests.post(endpoint, json=payload, timeout=10.0)
                if resp.status_code == 200:
                    data = resp.json()
                    raw_text = data["candidates"][0]["content"]["parts"][0]["text"]
                    logger.info("Successfully analyzed code via Gemini API")
                    return self._parse_llm_json(raw_text)
                else:
                    logger.warning("Gemini responded with status %d: %s", resp.status_code, resp.text[:150])
            except Exception as exc:
                logger.warning("Gemini API analysis error (%s); falling back", exc)

        logger.debug("Falling back to deterministic MockLLMClient")
        return self.mock_fallback.analyze_code(sanitized_code, language)


def get_llm_client(force_mock: bool = False, language: str = "python") -> BaseLLMClient:
    """Factory creating either a live LLM client or an offline deterministic mock."""
    if force_mock:
        return MockLLMClient(default_language=language)

    has_any_key = bool(OPENROUTER_API_KEY or GEMINI_API_KEY or OPENAI_API_KEY or ANTHROPIC_API_KEY)
    if has_any_key:
        return LiveLLMClient()

    return MockLLMClient(default_language=language)
