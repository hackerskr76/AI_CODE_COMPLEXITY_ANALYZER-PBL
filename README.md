# 🛡️ AI Code Complexity & Security Analyzer • Universal Polyglot SAST Edition

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://python.org)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.30%2B-FF4B4B.svg)](https://streamlit.io)
[![Tests](https://img.shields.io/badge/pytest-60%20passed-brightgreen.svg)](https://pytest.org)
[![Security](https://img.shields.io/badge/OWASP-Top%2010%20SAST-red.svg)](#-polyglot-sast--security-engine)
[![SARIF](https://img.shields.io/badge/SARIF-2.1.0%20Compliant-purple.svg)](#-export-formats)
[![Polyglot](https://img.shields.io/badge/Languages-15%2B%20Supported-purple.svg)](#-universal-polyglot-support)
[![Auto--Fix](https://img.shields.io/badge/Auto--Fix-Verified%20Score%20Boost-emerald.svg)](#-competitor-killer-capabilities)

An enterprise-grade, zero-trust universal polyglot source code complexity and security auditing engine with an immersive 3D animated Streamlit dashboard. Combines concrete syntax tree inspection with Tree-sitter, language-agnostic PII & secret redaction, thread-safe deterministic SQLite caching (WAL mode), OWASP Top 10 & CWE SAST vulnerability detection, weighted hybrid health and security scoring, Big-O asymptotic prediction, I/O & N+1 bottleneck detection, SOLID architectural smells, and automated refactoring with mathematically verified AST & SAST score deltas.

---

## 🌟 Core & Competitor-Killer Capabilities

- **🛡️ Polyglot SAST & OWASP Top 10 Engine (`src/analyzer/security/scanner.py`)**:
  - Scans source code across 15+ languages for critical security flaws:
    - **SQL Injection (CWE-89 / OWASP A03)**: Catches raw query string concatenations, f-strings, and template literals in SQL.
    - **OS Command Injection (CWE-78 / OWASP A03)**: Flags `subprocess(..., shell=True)`, `os.system()`, `child_process.exec()`, and `Runtime.getRuntime().exec()`.
    - **Arbitrary Code Execution (CWE-95 / CWE-94)**: Detects dynamic `eval()`, `exec()`, and `new Function()`.
    - **Insecure Deserialization (CWE-502 / OWASP A08)**: Detects `pickle.loads()` and `yaml.load()` without SafeLoader.
    - **Path Traversal (CWE-22 / OWASP A01)**: Enforces canonical `.resolve()` base-path boundary validation.
    - **Hardcoded Secrets & Private Keys (CWE-798 / OWASP A07)**: Flags live API tokens and embedded `-----BEGIN RSA PRIVATE KEY-----` blocks.
    - **Weak Cryptography & Insecure Hashing (CWE-327 / CWE-338)**: Detects MD5/SHA-1 password hashing and pseudo-random generators for sensitive tokens.
    - **Cross-Site Scripting (XSS / CWE-79)**: Flags `dangerouslySetInnerHTML` and unescaped `innerHTML =`.
    - **Server-Side Request Forgery (SSRF / CWE-918)**: Detects unvalidated external HTTP requests.
    - **ReDoS (CWE-1333)**: Catches catastrophic backtracking regular expressions.
  - Maps every finding to its **CWE ID**, **OWASP Category**, **Severity Tier**, **Line Number**, and **Concrete Code Patch**.
- **🔧 Auto-Fix & Verified Security Score Boost Studio**:
  - Automatically refactors complex, nested, or insecure code into production-hardened implementations:
    - Converts raw SQL concatenations into parameterized prepared statements.
    - Replaces `eval()` with safe `ast.literal_eval()`.
    - Removes `shell=True` and enforces validated argument lists.
    - Upgrades MD5 to SHA-256 and pseudorandom generators to `secrets`.
    - Replaces hardcoded credentials with runtime environment variables.
  - Deterministically re-runs the AST & SAST engines on the patched code to verify that **0 vulnerabilities remain** and displays the exact **+Score% gain** (e.g. `Security: 35% [CRITICAL] -> 100% [SECURE] (+65% Boost)`).
- **🚨 I/O & N+1 Bottleneck Detector**: Catches database queries and synchronous HTTP calls inside loops.
- **🏛️ SOLID & Architectural Smell Detector**: Detects God Classes (>300 lines), Long Parameter Lists (>5 arguments), Monolithic Methods (>50 lines), and Deep Coupling (nesting $\ge 4$).
- **🛡️ False-Positive Rule Suppressor**: UI multi-select and CLI option to mute specific static analysis rules.
- **⏱️ Big-O Asymptotic Complexity Estimator**: Automatically predicts Big-O time and space bounds ($O(1)$, $O(n)$, $O(n^2)$, $O(n^3)$, $O(2^n)$).
- **🌐 Universal Polyglot Support (15+ Languages)**: Python, JavaScript, TypeScript, React JSX/TSX, Java, C, C++, C#, Go, Rust, PHP, Ruby, Swift, Kotlin, SQL, and Shell scripts.
- **🔒 Zero-Trust PII & Secrets Shield**: ReDoS-safe scrubbing of API keys, tokens, private keys, database URLs, emails, and IP addresses.
- **⚡ Thread-Safe Deterministic SQLite Caching**: SQLite with Write-Ahead Logging (`WAL` mode) and SHA-256 verification.
- **⚖️ Weighted Hybrid Scoring (0–100)**: Holistic composite blending 60% Code Health (Cyclomatic, Cognitive, LLM) and 40% SAST Security Score.
- **🎯 CI/CD Quality & Security Gates**: Configurable thresholds returning `PASS` or `FAIL` status with automated exit codes.
- **✨ Full-Screen 3D Web Dashboard (`src/ui/app.py`)**:
  - Fixed hardware-accelerated 3D cyber-grid perspective floor and floating ambient glow orbs.
  - 3D tilt cards with glassmorphism, 4-stage rotating quantum gyroscope scanner animation, laser scanlines.
  - **3D Complexity Cube** & **3D Security Posture Cube** (`go.Scatter3d`).
  - Standard **OASIS SARIF 2.1.0**, JSON, and Markdown export.

---

## 🏗️ Architecture

```
ai-complexity-analyzer/
├── src/
│   ├── analyzer/
│   │   ├── cache/
│   │   │   ├── __init__.py
│   │   │   └── manager.py             # Thread-safe SQLite cache (WAL mode)
│   │   ├── llm/
│   │   │   ├── __init__.py
│   │   │   └── client.py              # MockLLMClient & LiveLLMClient
│   │   ├── metrics/
│   │   │   ├── __init__.py
│   │   │   ├── cyclomatic.py          # McCabe cyclomatic complexity calculator
│   │   │   ├── cognitive.py           # Cognitive complexity with nesting penalties
│   │   │   ├── hybrid.py              # Blended health & security scoring engine
│   │   │   └── polyglot.py            # Universal polyglot metrics & auto-fix engine
│   │   ├── parsers/
│   │   │   ├── __init__.py
│   │   │   └── tree_sitter_parser.py  # Concrete syntax tree extractor
│   │   ├── privacy/
│   │   │   ├── __init__.py
│   │   │   └── sanitizer.py           # ReDoS-safe PII & credential redactor
│   │   ├── security/
│   │   │   ├── __init__.py
│   │   │   └── scanner.py             # Polyglot SAST, OWASP Top 10 & Auto-Patcher
│   │   ├── runner.py                  # Facade orchestrator with path traversal guards
│   │   ├── schemas.py                 # Pydantic models for SAST, AST & Telemetry
│   │   └── __init__.py
│   ├── cli/
│   │   ├── __init__.py
│   │   └── main.py                    # Rich-formatted CLI (analyze, scan, cache)
│   ├── ui/
│   │   ├── __init__.py
│   │   ├── app.py                     # Full-screen 3D animated Streamlit dashboard
│   │   └── utils.py                   # 3D Plotly visualizers & SARIF/JSON exporters
│   ├── config.py                      # Global thresholds, file size limits & weights
│   └── __init__.py
├── tests/                             # Complete pytest suite (60 unit tests)
│   ├── conftest.py                    # Shared fixtures
│   ├── test_analyzer.py               # Core AST complexity and sanitizer tests
│   ├── test_cache.py                  # SQLite cache hit/miss, WAL concurrency & telemetry
│   ├── test_hybrid.py                 # Weighted health score & risk tier tests
│   ├── test_llm.py                    # Mock LLM client tests
│   ├── test_parser.py                 # Function extraction & Tree-sitter tests
│   ├── test_polyglot.py               # Polyglot metrics, Big-O, and rule suppression
│   ├── test_runner.py                 # AnalysisRunner facade & directory scan tests
│   ├── test_sanitizer_polyglot.py     # Multi-language credential redaction tests
│   ├── test_security_scanner.py       # OWASP Top 10 SAST & Auto-Patcher test suite
│   └── test_ui_utils.py               # 3D visualizers, dataframe & SARIF report tests
├── .env.example                       # Environment configuration template
├── requirements.txt                   # Complete production dependencies
└── README.md
```

---

## 🚀 Quick Start

### 1. Installation

Create a virtual environment and install dependencies:

```bash
# Windows
python -m venv venv
.\venv\Scripts\activate

# Linux / macOS
python3 -m venv venv
source venv/bin/activate

# Install requirements
pip install -r requirements.txt
```

### 2. Configure Environment (Optional)

Copy `.env.example` to `.env` to configure optional Live LLM API keys:

```bash
cp .env.example .env
```

If no API keys are provided, the analyzer runs in 100% offline mode using deterministic, language-aware Mock LLM reasoning.

### 3. Launch the 3D Animated Web Dashboard

```bash
streamlit run src/ui/app.py
```

Or with `PYTHONPATH`:
```bash
PYTHONPATH=. streamlit run src/ui/app.py
```

Open your browser to `http://localhost:8501`.

---

## 💻 CLI Commands

Powered by Typer and Rich with UTF-8 encoding support:

```bash
# Analyze a single file for complexity & SAST vulnerabilities
python -m src.cli.main analyze path/to/file.py

# Enforce Quality Gate (>=70) and export SARIF 2.1.0 for GitHub Code Scanning
python -m src.cli.main analyze src/core.py --min-score 70 --export-sarif results.sarif

# Recursively scan repository with path traversal protection
python -m src.cli.main scan src/ --export-json audit.json --export-md report.md

# Inspect SQLite cache telemetry
python -m src.cli.main cache-stats

# Purge cache
python -m src.cli.main cache-clear
```

---

## 🧪 Verification & Test Suite

Run the complete 60-test verification suite:

```bash
pytest -v
```

All **60 tests** verify:
- Detection of SQL Injection, Command Injection (`shell=True`), Insecure Eval, Deserialization (`pickle`/`yaml`), Hardcoded Secrets, Weak Cryptography (MD5), and XSS across Python, JS/TS, Java, and C++.
- Deterministic Auto-Fixing and verified +Score% boost (`patched_score > original_score` and `0 vulnerabilities remaining`).
- Path-traversal boundary protection (`Path.resolve().is_relative_to()`) and oversized file DoS guards (`MAX_SCAN_FILE_SIZE_BYTES`).
- Thread-safe SQLite caching with WAL mode concurrency.
- Standard OASIS SARIF 2.1.0 output formatting for CI/CD integration.
