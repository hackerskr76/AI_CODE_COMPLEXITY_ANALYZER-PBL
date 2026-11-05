"""Central configuration module for the AI Code Complexity & Security Analyzer.

Loads environment variables from .env if present, default paths,
supported languages, tunable complexity weights, and SAST security parameters.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Set

# Base repository root directory
REPO_ROOT: Path = Path(__file__).resolve().parent.parent

# Attempt to load .env from repository root
_env_file = REPO_ROOT / ".env"
if _env_file.exists():
    try:
        from dotenv import load_dotenv
        load_dotenv(dotenv_path=_env_file, override=False)
    except ImportError:
        # Fallback pure-Python .env parser
        try:
            with open(_env_file, "r", encoding="utf-8") as _f:
                for _line in _f:
                    _stripped = _line.strip()
                    if _stripped and not _stripped.startswith("#") and "=" in _stripped:
                        _k, _, _v = _stripped.partition("=")
                        _k = _k.strip()
                        _v = _v.strip().strip("'\"")
                        if _k and _k not in os.environ:
                            os.environ[_k] = _v
        except Exception:
            pass

# Database & Cache settings
DEFAULT_CACHE_DB_PATH: str = os.getenv("CACHE_DB_PATH", str(REPO_ROOT / ".complexity_cache.db"))

# CI/CD Quality & Security Gate defaults
DEFAULT_MIN_SCORE: int = int(os.getenv("QUALITY_GATE_MIN_SCORE", "65"))
DEFAULT_SECURITY_MIN_SCORE: int = int(os.getenv("SECURITY_GATE_MIN_SCORE", "70"))

# Maximum allowable file size for scanning (5 MB) to prevent Denial of Service (CWE-400)
MAX_SCAN_FILE_SIZE_BYTES: int = int(os.getenv("MAX_SCAN_FILE_SIZE_BYTES", str(5 * 1024 * 1024)))

# LLM Configuration
GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
OPENROUTER_API_KEY: str = os.getenv("OPENROUTER_API_KEY", "")
ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")
LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "openrouter").lower()

# Tunable scoring weights
CYCLOMATIC_WEIGHT: float = 0.30
COGNITIVE_WEIGHT: float = 0.30
LLM_WEIGHT: float = 0.40
MAX_CYCLOMATIC_THRESHOLD: float = 20.0
MAX_COGNITIVE_THRESHOLD: float = 20.0

# Holistic Scoring Weights: 60% Code Health + 40% Security
HEALTH_WEIGHT: float = 0.60
SECURITY_WEIGHT: float = 0.40

# Security Vulnerability Penalties
CRITICAL_VULN_PENALTY: float = 30.0
HIGH_VULN_PENALTY: float = 15.0
MEDIUM_VULN_PENALTY: float = 5.0
LOW_VULN_PENALTY: float = 2.0

# Supported languages & file extension mappings
SUPPORTED_EXTENSIONS: Dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".jsx": "jsx",
    ".tsx": "tsx",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hh": "cpp",
    ".cs": "csharp",
    ".go": "go",
    ".rs": "rust",
    ".php": "php",
    ".rb": "ruby",
    ".swift": "swift",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
}

# Directories to exclude automatically during recursive repository scanning
EXCLUDED_SCAN_DIRS: Set[str] = {
    ".git",
    ".github",
    ".vscode",
    ".idea",
    "node_modules",
    "venv",
    ".venv",
    "env",
    ".env",
    "__pycache__",
    ".pytest_cache",
    ".tox",
    ".next",
    "dist",
    "build",
    "target",
    "out",
    "vendor",
    "bin",
    "obj",
}
