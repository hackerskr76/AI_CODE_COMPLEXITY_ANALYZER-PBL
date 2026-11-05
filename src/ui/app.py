"""AI Code Complexity & Security Analyzer — 3D Animated Polyglot Web Dashboard & Auto-Patcher.

Ultra-modern 3D-animated dark-glassmorphism interface featuring a full-screen fixed
perspective cyber-grid background, hardware-accelerated 3D tilt cards, 4-stage quantum
gyroscope loading choreography, laser scanline effects, interactive 3D Complexity & Vulnerability Cubes,
and a deterministic Auto-Fix Studio with verified AST & SAST score boost calculations.

Launch with:
    streamlit run src/ui/app.py
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# ---------------------------------------------------------------------------
# Ensure root project directory is on sys.path for clean src.* imports
# ---------------------------------------------------------------------------
_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from src.analyzer.cache.manager import CacheManager
from src.analyzer.llm.client import get_llm_client
from src.analyzer.privacy.sanitizer import CodeSanitizer
from src.analyzer.runner import AnalysisRunner
from src.analyzer.schemas import FileAnalysisResult, FunctionMetric
from src.config import (
    DEFAULT_MIN_SCORE,
    DEFAULT_SECURITY_MIN_SCORE,
    GEMINI_API_KEY,
    OPENAI_API_KEY,
    OPENROUTER_API_KEY,
)
from src.ui.utils import (
    LANGUAGE_BADGES,
    MULTI_LANGUAGE_TEMPLATES,
    build_3d_complexity_cube,
    build_3d_vulnerability_cube,
    build_summary_dataframe,
    build_vulnerability_dataframe,
    generate_json_report,
    generate_markdown_report,
    generate_sarif_report,
    get_3d_gyroscope_html,
    get_fullscreen_3d_cyber_grid_html,
    get_gate_status,
    get_language_badge,
    get_risk_badge,
    get_security_badge,
    get_severity_badge,
    safe_html,
)

# ---------------------------------------------------------------------------
# Streamlit Page Setup
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="AI Complexity & Security Analyzer • 3D Polyglot Edition",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Session State Initialization
# ---------------------------------------------------------------------------
if "analysis_results" not in st.session_state:
    st.session_state.analysis_results: List[FileAnalysisResult] = []
if "snippet_result" not in st.session_state:
    st.session_state.snippet_result: Optional[FileAnalysisResult] = None
if "cache_mgr" not in st.session_state:
    st.session_state.cache_mgr = CacheManager()
if "sanitizer" not in st.session_state:
    st.session_state.sanitizer = CodeSanitizer()
if "selected_template_lang" not in st.session_state:
    st.session_state.selected_template_lang = "Python"

cache: CacheManager = st.session_state.cache_mgr
sanitizer: CodeSanitizer = st.session_state.sanitizer

has_live_key = bool(
    OPENROUTER_API_KEY
    or GEMINI_API_KEY
    or OPENAI_API_KEY
    or os.getenv("ANTHROPIC_API_KEY")
)

# ---------------------------------------------------------------------------
# Full-Screen 3D Animated Background Injection
# ---------------------------------------------------------------------------
st.markdown(get_fullscreen_3d_cyber_grid_html(), unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Sidebar Controls & 3D Dynamics
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown("### 🛡️ 3D Security & Quality Controls")

    motion_dynamics = st.radio(
        "3D Motion Dynamics",
        ["🚀 Full 3D Quantum Motion", "🍃 Reduced Motion (2D)"],
        index=0,
        help="Toggle hardware-accelerated CSS3 3D perspective transforms and keyframes.",
    )
    is_3d_enabled = "Full 3D" in motion_dynamics

    st.markdown("---")
    use_ai = st.toggle(
        "🤖 AI Semantic Analysis",
        value=True,
        help="Enable hybrid health scoring combining static metrics with LLM maintainability.",
    )

    ai_mode_label = "Live LLM (OpenRouter/API)" if has_live_key else "Mock LLM (Offline)"
    st.caption(f"Active Provider: **{ai_mode_label}**")

    sanitize_pii = st.toggle(
        "🔒 Zero-Trust PII Shield",
        value=True,
        help="Redact tokens, credentials, private keys, database URLs, and emails before analysis.",
    )

    min_score = st.slider(
        "Quality Gate Threshold",
        min_value=30,
        max_value=95,
        value=DEFAULT_MIN_SCORE,
        step=5,
        help="Minimum overall health score required for CI/CD pipeline pass.",
    )

    min_sec_score = st.slider(
        "Security Gate Threshold",
        min_value=30,
        max_value=100,
        value=DEFAULT_SECURITY_MIN_SCORE,
        step=5,
        help="Minimum SAST security score required for CI/CD security clearance.",
    )

    st.markdown("---")
    st.markdown("### ⚙️ False-Positive Rule Suppressor")
    st.caption("Toggle specific SAST or code smell rules to prevent false positives.")

    suppress_sqli = st.checkbox("Mute Rule: SQL Injection (SEC-SQLI)", value=False)
    suppress_cmd = st.checkbox("Mute Rule: Command Injection (SEC-CMD)", value=False)
    suppress_eval = st.checkbox("Mute Rule: Insecure Eval (SEC-EVAL)", value=False)
    suppress_io = st.checkbox("Mute Rule: N+1 Database Queries in Loops", value=False)
    suppress_god = st.checkbox("Mute Rule: God Class / Monolith Smells", value=False)

    active_suppressed_rules: Set[str] = set()
    if suppress_sqli:
        active_suppressed_rules.update(["SEC-SQLI-001", "SEC-SQLI-002"])
    if suppress_cmd:
        active_suppressed_rules.update(["SEC-CMD-001", "SEC-CMD-002", "SEC-CMD-003"])
    if suppress_eval:
        active_suppressed_rules.update(["SEC-EVAL-001", "SEC-EVAL-002"])
    if suppress_io:
        active_suppressed_rules.add("IO_LOOP_QUERY")
    if suppress_god:
        active_suppressed_rules.add("ARCH_GOD_CLASS")

    st.markdown("---")
    st.markdown("### ⚡ SQLite Cache Telemetry")
    telemetry = cache.get_telemetry()
    col_c1, col_c2 = st.columns(2)
    col_c1.metric("Hits", telemetry.hits)
    col_c2.metric("Misses", telemetry.misses)
    st.caption(f"Hit Rate: **{telemetry.hit_rate_pct}%** | DB Rows: **{telemetry.database_entries}**")

    if st.button("🗑️ Purge Cache"):
        purged = cache.clear()
        st.toast(f"Purged {purged} cache entries!", icon="🧹")

# ---------------------------------------------------------------------------
# CSS Injection: 3D Perspective Tilt Cards & Cyber-Glassmorphism
# ---------------------------------------------------------------------------
st.markdown(
    f"""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Inter:wght@400;600;700;800&display=swap');

    /* Specific Typography targeting text elements only (preserving Streamlit Material Icons) */
    p, h1, h2, h3, h4, h5, h6, label, .stMarkdown, .stTable {{
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }}
    code, pre, .stCodeBlock {{
        font-family: 'JetBrains Mono', monospace !important;
    }}

    /* Streamlit Material Icons font safety preservation */
    [data-testid="stIconMaterial"],
    .material-icons,
    .material-symbols-rounded,
    span[translate="no"] {{
        font-family: 'Material Symbols Rounded', 'Material Icons' !important;
        font-weight: normal !important;
        font-style: normal !important;
        letter-spacing: normal !important;
        text-transform: none !important;
        white-space: nowrap !important;
        word-wrap: normal !important;
        direction: ltr !important;
        -webkit-font-smoothing: antialiased !important;
    }}

    /* Make Streamlit container background semi-transparent so 3D cyber scene is fully visible */
    [data-testid="stAppViewContainer"],
    .stApp {{
        background: radial-gradient(circle at 50% 20%, rgba(15, 23, 42, 0.75) 0%, rgba(2, 6, 23, 0.92) 100%) !important;
    }}

    [data-testid="stHeader"] {{
        background: transparent !important;
    }}

    /* Main Container Glassmorphism */
    .block-container {{
        max-width: 1300px;
        padding-top: 2rem;
        padding-bottom: 4rem;
        position: relative;
        z-index: 2;
    }}

    /* Hero Banner */
    .hero-container {{
        background: radial-gradient(circle at 50% 0%, rgba(56, 189, 248, 0.15) 0%, rgba(15, 23, 42, 0.6) 80%);
        border: 1px solid rgba(56, 189, 248, 0.3);
        border-radius: 20px;
        padding: 2.2rem 2.5rem;
        margin-bottom: 2rem;
        box-shadow: 0 0 50px rgba(56, 189, 248, 0.12);
        backdrop-filter: blur(16px);
        -webkit-backdrop-filter: blur(16px);
        position: relative;
        overflow: hidden;
    }}
    .hero-container::before {{
        content: '';
        position: absolute;
        top: 0;
        left: -100%;
        width: 200%;
        height: 2px;
        background: linear-gradient(90deg, transparent, #38bdf8, #a855f7, transparent);
        animation: scanline-pass 6s ease-in-out infinite;
    }}
    .hero-title {{
        font-size: 2.4rem;
        font-weight: 800;
        background: linear-gradient(135deg, #ffffff 20%, #38bdf8 60%, #a855f7 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 0.4rem;
        letter-spacing: -0.02em;
    }}
    .hero-subtitle {{
        color: #94a3b8;
        font-size: 1.05rem;
        font-weight: 400;
        max-width: 820px;
        line-height: 1.6;
    }}

    /* 3D KPI Cards Grid */
    .kpi-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
        gap: 1.1rem;
        margin-bottom: 1.8rem;
        perspective: 1000px;
    }}
    .metric-card-3d {{
        background: rgba(15, 23, 42, 0.7);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 16px;
        padding: 1.3rem 1.1rem;
        box-shadow: 0 10px 25px rgba(0, 0, 0, 0.4);
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        transition: transform 0.35s cubic-bezier(0.2, 0.8, 0.2, 1), box-shadow 0.35s ease, border-color 0.35s ease;
        position: relative;
        overflow: hidden;
    }}
    .metric-card-3d:hover {{
        transform: {"translateY(-6px) rotateX(4deg) scale(1.02)" if is_3d_enabled else "translateY(-4px)"};
        border-color: rgba(56, 189, 248, 0.45);
        box-shadow: 0 16px 35px rgba(56, 189, 248, 0.2);
    }}
    .metric-card-3d h3 {{
        color: #94a3b8;
        font-size: 0.82rem;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        margin: 0 0 0.5rem 0;
        font-weight: 600;
    }}
    .metric-card-3d .value {{
        font-size: 1.85rem;
        font-weight: 800;
        line-height: 1.1;
        margin-bottom: 0.35rem;
        font-family: 'JetBrains Mono', monospace;
    }}
    .metric-card-3d p {{
        margin: 0;
        font-size: 0.78rem;
        color: #64748b;
    }}

    /* Risk Status Colors */
    .risk-low {{ color: #10b981 !important; text-shadow: 0 0 16px rgba(16, 185, 129, 0.4); }}
    .risk-medium {{ color: #f59e0b !important; text-shadow: 0 0 16px rgba(245, 158, 11, 0.4); }}
    .risk-high {{ color: #ef4444 !important; text-shadow: 0 0 16px rgba(239, 68, 68, 0.4); }}
    .risk-critical {{ color: #f43f5e !important; text-shadow: 0 0 20px rgba(244, 63, 94, 0.6); }}

    /* Auto-Fix Verified Boost Banner */
    .autofix-banner {{
        background: linear-gradient(135deg, rgba(16, 185, 129, 0.14) 0%, rgba(56, 189, 248, 0.1) 100%);
        border: 1px solid rgba(16, 185, 129, 0.4);
        border-radius: 16px;
        padding: 1.4rem 1.8rem;
        margin: 1.5rem 0;
        box-shadow: 0 0 30px rgba(16, 185, 129, 0.15);
    }}
    .autofix-header {{
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 0.8rem;
    }}
    .autofix-title {{
        font-size: 1.25rem;
        font-weight: 700;
        color: #ffffff;
    }}
    .autofix-boost {{
        font-size: 1.15rem;
        font-weight: 800;
        color: #10b981;
        background: rgba(16, 185, 129, 0.2);
        padding: 0.35rem 0.85rem;
        border-radius: 9999px;
        border: 1px solid rgba(16, 185, 129, 0.4);
        font-family: 'JetBrains Mono', monospace;
    }}

    /* Laser Scanner Simulation */
    .laser-scan-container {{
        position: relative;
        width: 100%;
        height: 4px;
        background: rgba(56, 189, 248, 0.1);
        border-radius: 2px;
        overflow: hidden;
        margin: 0.5rem 0 1.2rem 0;
    }}
    .laser-scan-line {{
        position: absolute;
        top: 0;
        left: 0;
        height: 100%;
        width: 25%;
        background: linear-gradient(90deg, transparent, #38bdf8, #a855f7, transparent);
        box-shadow: 0 0 12px #38bdf8;
        animation: laser-sweep 2s ease-in-out infinite alternate;
    }}

    @keyframes laser-sweep {{
        0% {{ left: 0%; }}
        100% {{ left: 75%; }}
    }}
    @keyframes scanline-pass {{
        0% {{ left: -100%; }}
        50% {{ left: 100%; }}
        100% {{ left: 100%; }}
    }}
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Hero Header
# ---------------------------------------------------------------------------
st.markdown(
    """
    <div class="hero-container">
        <div class="hero-title">🛡️ AI Code Complexity & Security Analyzer</div>
        <div class="hero-subtitle">
            Universal Polyglot SAST & Complexity Engine: Detects OWASP Top 10 vulnerabilities,
            CWE risks, McCabe Cyclomatic, Cognitive nesting loads, and Big-O bottlenecks across
            15+ programming languages. Deterministically patches flaws and verifies the +Score% boost.
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)


def run_quantum_analysis(code: str, language: Optional[str] = None) -> FileAnalysisResult:
    """Execute analysis pipeline with security SAST and auto-patching."""
    llm_instance = get_llm_client(force_mock=not has_live_key)
    runner = AnalysisRunner(
        use_ai=use_ai,
        sanitize=sanitize_pii,
        llm_client=llm_instance,
        cache=cache,
        suppressed_rules=active_suppressed_rules,
    )
    return runner.analyze_snippet(
        code,
        label="<snippet>",
        language=language,
        suppressed_rules=active_suppressed_rules,
    )


# ---------------------------------------------------------------------------
# Main Tabs Navigation
# ---------------------------------------------------------------------------
tab1, tab2, tab3, tab4 = st.tabs([
    "📝 3D Snippet & SAST Auto-Patcher",
    "📁 Multi-File & Repository Scanner",
    "🪐 3D Interactive Analytics",
    "💾 Export SARIF, JSON & Markdown",
])

# ===========================================================================
# TAB 1: 3D Polyglot Snippet & SAST Auto-Patcher
# ===========================================================================
with tab1:
    st.markdown("#### Real-Time Polyglot Code Review, OWASP SAST & Auto-Patcher")

    col_lang, col_status = st.columns([1, 2])
    with col_lang:
        lang_choice = st.selectbox(
            "Select Language Preset (with OWASP Vulnerability Sample)",
            ["Auto-Detect"] + list(MULTI_LANGUAGE_TEMPLATES.keys()),
            index=1,
            help="Choose Auto-Detect or pre-populate realistic multi-language templates with SQLi, command injection, and N+1 bottlenecks.",
        )

    template_code = MULTI_LANGUAGE_TEMPLATES.get(lang_choice, MULTI_LANGUAGE_TEMPLATES["Python"])

    code_input = st.text_area(
        "Source Code Snippet",
        value=template_code,
        height=280,
        placeholder="Paste Python, TypeScript, Java, C++, Go, Rust, or SQL source code here...",
        label_visibility="collapsed",
    )

    col_btn, col_meta = st.columns([1, 3])
    with col_btn:
        analyze_clicked = st.button("🚀 Analyze with 3D Quantum SAST", type="primary", use_container_width=True)
    with col_meta:
        target_lang = None if lang_choice == "Auto-Detect" else lang_choice.lower().split()[0]
        st.caption(f"Target Preset: **{lang_choice}** | PII Shield: **{'ACTIVE' if sanitize_pii else 'OFF'}** | Rules Muted: **{len(active_suppressed_rules)}**")

    # 4-Stage Holographic Loading Animation
    if analyze_clicked and code_input.strip():
        loader_placeholder = st.empty()
        loader_placeholder.markdown(get_3d_gyroscope_html(), unsafe_allow_html=True)

        with st.status("Initializing Quantum SAST & Analysis Pipeline...", expanded=True) as status_box:
            st.write("🔍 Stage 1/4: Parsing Polyglot AST & Structural Graph...")
            time.sleep(0.12)
            st.write("🛡️ Stage 2/4: Running OWASP Top 10 & CWE Vulnerability Scan...")
            time.sleep(0.12)
            st.write("🔒 Stage 3/4: Scrubbing PII Secrets & Checking SOLID / I/O Bottlenecks...")
            res = run_quantum_analysis(code_input, language=target_lang)
            time.sleep(0.12)
            st.write("🔧 Stage 4/4: Synthesizing Auto-Patch & Verifying +Score% Boost...")
            time.sleep(0.12)
            status_box.update(label="3D Quantum SAST & Auto-Patch Generation Complete!", state="complete", expanded=False)

        loader_placeholder.empty()
        st.session_state.snippet_result = res
        st.toast(f"Analyzed {res.language.capitalize()} snippet with verified auto-patch!", icon="✨")

    # Render Results
    if st.session_state.snippet_result:
        res = st.session_state.snippet_result
        gate_badge, passed = get_gate_status(res.overall_score, min_score)
        sec_badge = get_security_badge(res.security_score)
        risk_class = f"risk-{res.risk_category.lower()}"

        st.markdown("---")

        # 3D Tilt KPI Cards Grid
        big_o_label = res.big_o.time_complexity if res.big_o else "O(1)"
        vuln_count = len(res.vulnerabilities)
        vuln_color = "#ef4444" if vuln_count > 0 else "#10b981"

        st.markdown(
            f"""
            <div class="kpi-grid">
                <div class="metric-card-3d">
                    <h3>Health Score</h3>
                    <div class="value {risk_class}">{res.overall_score:.1f}</div>
                    <p>{safe_html(gate_badge)} (Gate: ≥{min_score})</p>
                </div>
                <div class="metric-card-3d">
                    <h3>Security Score</h3>
                    <div class="value" style="color: {'#10b981' if res.security_score >= 80 else '#ef4444'};">{res.security_score:.1f}%</div>
                    <p>{safe_html(sec_badge)}</p>
                </div>
                <div class="metric-card-3d">
                    <h3>Vulnerabilities</h3>
                    <div class="value" style="color: {vuln_color};">{vuln_count}</div>
                    <p>{'Zero flaws' if vuln_count == 0 else f'{res.security_summary.critical_count if res.security_summary else 0} Critical'}</p>
                </div>
                <div class="metric-card-3d">
                    <h3>Language</h3>
                    <div class="value" style="font-size: 1.35rem; padding-top: 0.35rem;">{safe_html(get_language_badge(res.language))}</div>
                    <p>{res.total_lines} lines ({res.code_lines} SLOC)</p>
                </div>
                <div class="metric-card-3d">
                    <h3>Cyclomatic</h3>
                    <div class="value" style="color: #6366f1;">{res.cyclomatic_complexity}</div>
                    <p>Independent paths</p>
                </div>
                <div class="metric-card-3d">
                    <h3>Cognitive</h3>
                    <div class="value" style="color: #ec4899;">{res.cognitive_complexity}</div>
                    <p>Nesting load</p>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # SAST Vulnerability Findings Table
        if res.vulnerabilities:
            st.markdown(f"#### 🚨 Detected SAST Vulnerabilities ({len(res.vulnerabilities)})")
            df_vulns = build_vulnerability_dataframe(res.vulnerabilities)
            st.dataframe(df_vulns, use_container_width=True, hide_index=True)

        # Architectural Smells & I/O Bottlenecks Warnings
        if res.io_bottlenecks or res.smells:
            c_io, c_smell = st.columns(2)
            with c_io:
                if res.io_bottlenecks:
                    st.error(f"🚨 **{len(res.io_bottlenecks)} I/O & N+1 Bottleneck(s) Detected:**")
                    for b in res.io_bottlenecks:
                        st.caption(f"- **{b.bottleneck_type}** at line {b.line}: `{b.call_name}`\n  *{b.description}*")
                else:
                    st.success("✅ **I/O Bottlenecks:** No queries or synchronous HTTP inside loops.")
            with c_smell:
                if res.smells:
                    st.warning(f"⚠️ **{len(res.smells)} SOLID & Architectural Smell(s):**")
                    for s in res.smells:
                        st.caption(f"- **{s.smell_type}** ({s.entity_name}): {s.description}")
                else:
                    st.success("✅ **SOLID Smells:** Class and method sizes conform to single-responsibility bounds.")

        # ===================================================================
        # AUTO-PATCHER: Verified Score Boost & Security Remediation Studio
        # ===================================================================
        if res.autofix and (res.overall_score < 100.0 or res.autofix.score_delta > 0 or len(res.vulnerabilities) > 0):
            sec_boost_str = f"Security: {res.autofix.security_score_before:.1f}% ➔ {res.autofix.security_score_after:.1f}% (+{res.autofix.security_score_delta:.1f}%)"
            st.markdown(
                f"""
                <div class="autofix-banner">
                    <div class="autofix-header">
                        <div class="autofix-title">🔧 Auto-Fix & Security Auto-Patcher Engine</div>
                        <div class="autofix-boost">
                            Health: {res.overall_score:.1f}% ➔ {res.autofix.projected_score:.1f}% (+{res.autofix.score_delta:.1f}%) | {sec_boost_str}
                        </div>
                    </div>
                    <p style="color: #94a3b8; font-size: 0.88rem; margin: 0.4rem 0 0 0;">
                        Auto-remediation and cryptographic patches generated and deterministically verified by the AST & SAST engines.
                        Guaranteed zero hallucinations: the post-fix score is re-computed from source syntax.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )

            # Metric Improvement Table with mathematically verified dynamic deltas
            def _format_impact(before_val: int, after_val: int, metric_name: str) -> str:
                diff = before_val - after_val
                if diff > 0:
                    pct = round((diff / max(1, before_val)) * 100)
                    return f"🔻 -{pct}% {metric_name} ({before_val} ➔ {after_val})"
                elif diff < 0:
                    pct = round((abs(diff) / max(1, before_val)) * 100)
                    return f"🔺 +{pct}% {metric_name} ({before_val} ➔ {after_val})"
                else:
                    return f"⚖️ Unchanged ({before_val}) — Already Optimal"

            v_before = res.autofix.vulnerabilities_before
            v_after = res.autofix.vulnerabilities_after
            if v_before > 0 and v_after == 0:
                v_impact = f"🛡️ 100% Patched to 0 Vulnerabilities ({v_before} ➔ 0)"
            elif v_before > v_after:
                v_diff = v_before - v_after
                v_pct = round((v_diff / max(1, v_before)) * 100)
                v_impact = f"🛡️ -{v_pct}% Vulnerabilities Patched ({v_before} ➔ {v_after})"
            else:
                v_impact = f"⚖️ Clean ({v_before}) — Zero Vulnerabilities"

            sec_b = res.autofix.security_score_before
            sec_a = res.autofix.security_score_after
            sec_delta = res.autofix.security_score_delta
            if sec_delta > 0:
                sec_impact = f"🚀 +{sec_delta:.1f}% Verified Security Boost ({sec_b:.1f}% ➔ {sec_a:.1f}%)"
            else:
                sec_impact = f"🛡️ Solid Security ({sec_b:.1f}%)"

            orig_cyclo = int(res.autofix.original_metrics.get("cyclomatic", res.cyclomatic_complexity))
            fix_cyclo = int(res.autofix.fixed_metrics.get("cyclomatic", 1))

            orig_cog = int(res.autofix.original_metrics.get("cognitive", res.cognitive_complexity))
            fix_cog = int(res.autofix.fixed_metrics.get("cognitive", 0))

            orig_nest = int(res.autofix.original_metrics.get("nesting", res.max_nesting_depth))
            fix_nest = int(res.autofix.fixed_metrics.get("nesting", 0))

            delta_df = pd.DataFrame([
                {
                    "Metric": "SAST Security Vulnerabilities",
                    "Before (Original)": str(v_before),
                    "After (Auto-Fix)": f"{v_after} (0 remaining)" if v_after == 0 else str(v_after),
                    "Optimization Impact": v_impact,
                },
                {
                    "Metric": "Security Posture Score",
                    "Before (Original)": f"{sec_b:.1f}%",
                    "After (Auto-Fix)": f"{sec_a:.1f}%",
                    "Optimization Impact": sec_impact,
                },
                {
                    "Metric": "McCabe Cyclomatic Complexity",
                    "Before (Original)": str(orig_cyclo),
                    "After (Auto-Fix)": str(fix_cyclo),
                    "Optimization Impact": _format_impact(orig_cyclo, fix_cyclo, "Branching Paths"),
                },
                {
                    "Metric": "Cognitive Complexity",
                    "Before (Original)": str(orig_cog),
                    "After (Auto-Fix)": str(fix_cog),
                    "Optimization Impact": _format_impact(orig_cog, fix_cog, "Cognitive Load"),
                },
                {
                    "Metric": "Max Nesting Depth",
                    "Before (Original)": str(orig_nest),
                    "After (Auto-Fix)": str(fix_nest),
                    "Optimization Impact": _format_impact(orig_nest, fix_nest, "Nesting Depth"),
                },
            ])
            st.dataframe(delta_df, use_container_width=True, hide_index=True)

            with st.expander("💡 Applied Architectural & Security Patches", expanded=True):
                for imp in res.autofix.improvements:
                    st.write(f"- 💡 {imp}")

            # Side-by-Side Code Diff View
            c_orig, c_fixed = st.columns(2)
            with c_orig:
                st.markdown("##### 🔴 Original Vulnerable / Messy Code")
                st.code(code_input, language=res.language)
            with c_fixed:
                st.markdown("##### 🟢 Patched & Hardened Production Code")
                st.code(res.autofix.refactored_code, language=res.language)
                st.download_button(
                    label="📥 Download Patched Production Code",
                    data=res.autofix.refactored_code,
                    file_name=f"patched_{datetime.now():%Y%m%d_%H%M%S}.{res.language}",
                    mime="text/plain",
                    use_container_width=True,
                )

            # Optional Dependency Mocker Preview
            if res.autofix.mocked_stub:
                with st.expander("🧪 Auto-Generated Unit Test Dependency Mock Stub", expanded=False):
                    st.caption("Copy this mock fixture into your test suite to mock detected external I/O & database calls.")
                    st.code(res.autofix.mocked_stub, language="python" if res.language == "python" else "typescript")

        col_code, col_gauge = st.columns([1, 1])

        with col_code:
            st.markdown(f"##### 📄 Code Inspection ({'🔒 Sanitized' if sanitize_pii else 'Original'})")
            display_code = sanitizer.sanitize(code_input) if sanitize_pii else code_input
            code_lang = res.language if res.language in ("python", "javascript", "typescript", "java", "cpp", "c", "go", "rust", "sql") else "text"

            # Laser Scanline Overlay
            st.markdown('<div class="laser-scan-container"><div class="laser-scan-line"></div></div>', unsafe_allow_html=True)
            st.code(display_code, language=code_lang)

            if res.redaction_summary and res.redaction_summary.total_redacted > 0:
                st.info(
                    f"🛡️ **PII Shield Scrubbed {res.redaction_summary.total_redacted} Secret(s):** "
                    + ", ".join(f"{cat}: {cnt}" for cat, cnt in res.redaction_summary.categories.items())
                )

        with col_gauge:
            # Radial Plotly Quality Gauge
            fig_gauge = go.Figure(go.Indicator(
                mode="gauge+number+delta",
                value=res.overall_score,
                delta={"reference": min_score, "increasing": {"color": "#10b981"}, "decreasing": {"color": "#ef4444"}},
                gauge={
                    "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#475569"},
                    "bar": {"color": "#6366f1", "thickness": 0.28},
                    "bgcolor": "rgba(15, 23, 42, 0.4)",
                    "borderwidth": 1,
                    "bordercolor": "rgba(255, 255, 255, 0.1)",
                    "steps": [
                        {"range": [0, 15], "color": "rgba(244, 63, 94, 0.25)"},
                        {"range": [15, 50], "color": "rgba(239, 68, 68, 0.2)"},
                        {"range": [50, 80], "color": "rgba(245, 158, 11, 0.2)"},
                        {"range": [80, 100], "color": "rgba(16, 185, 129, 0.2)"},
                    ],
                    "threshold": {
                        "line": {"color": "#ef4444", "width": 4},
                        "thickness": 0.8,
                        "value": min_score,
                    },
                },
                title={"text": f"Composite Score ({res.risk_category} Risk)", "font": {"size": 16, "color": "#cbd5e1"}},
                number={"font": {"size": 42, "color": "#f8fafc"}},
            ))
            fig_gauge.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font={"color": "#94a3b8"},
                height=250,
                margin=dict(t=30, b=10, l=30, r=30),
            )
            st.plotly_chart(fig_gauge, use_container_width=True)

            if res.llm_response:
                cache_tag = "⚡ From SQLite Cache" if res.cache_hit else "🤖 Computed via AI"
                st.markdown(f"**AI Semantic Recommendations** ({cache_tag})")
                st.caption(res.llm_response.summary)
                for sug in res.llm_response.suggestions:
                    st.markdown(f"- 💡 {sug}")

        if res.functions:
            with st.expander(f"🧩 Function-Level Breakdown ({len(res.functions)} detected)", expanded=False):
                func_rows = [
                    {
                        "Function": f"`{fn.name}`",
                        "Line Range": f"{fn.start_line} – {fn.end_line}",
                        "Cyclomatic": fn.cyclomatic_complexity,
                        "Cognitive": fn.cognitive_complexity,
                        "Severity": (
                            "🔴 High" if fn.cyclomatic_complexity > 8 or fn.cognitive_complexity > 8
                            else "🟡 Moderate" if fn.cyclomatic_complexity > 4 or fn.cognitive_complexity > 4
                            else "🟢 Clean"
                        ),
                    }
                    for fn in res.functions
                ]
                st.dataframe(func_rows, use_container_width=True, hide_index=True)


# ===========================================================================
# TAB 2: Multi-Language File & Directory Scanner
# ===========================================================================
with tab2:
    st.markdown("#### Recursively Scan Multi-Language Repositories with Path Traversal Protection")

    scan_mode = st.radio(
        "Scanning Mode",
        ["📁 Scan Local Directory Path", "📤 Upload Polyglot Source Files"],
        horizontal=True,
    )

    if scan_mode == "📁 Scan Local Directory Path":
        c_path, c_lang = st.columns([3, 1])
        with c_path:
            target_dir = st.text_input(
                "Repository Path",
                value=str(Path(_PROJECT_ROOT) / "src"),
                help="Absolute or relative path to scan recursively.",
            )
        with c_lang:
            lang_filter_choice = st.selectbox(
                "Filter by Language",
                ["All Languages"] + sorted(list(set(LANGUAGE_BADGES.keys()))),
            )

        recurse_flag = st.checkbox("Recurse into subdirectories", value=True)

        if st.button("🔎 Scan Directory with Laser Sweep", type="primary"):
            p = Path(target_dir).resolve()
            if not p.exists() or not p.is_dir():
                st.error(f"Provided path does not exist or is not a directory: `{target_dir}`")
            else:
                llm_inst = get_llm_client(force_mock=not has_live_key)
                runner = AnalysisRunner(
                    use_ai=use_ai,
                    sanitize=sanitize_pii,
                    llm_client=llm_inst,
                    cache=cache,
                    suppressed_rules=active_suppressed_rules,
                )
                filter_val = None if lang_filter_choice == "All Languages" else lang_filter_choice.lower()

                with st.spinner("Executing laser scan across polyglot modules..."):
                    results = runner.analyze_directory(
                        str(p),
                        recursive=recurse_flag,
                        language_filter=filter_val,
                        suppressed_rules=active_suppressed_rules,
                    )
                    st.session_state.analysis_results = results

                st.toast(f"Successfully processed {len(results)} source file(s)!", icon="🎉")

    else:
        uploaded_files = st.file_uploader(
            "Select polyglot source files (.py, .js, .ts, .java, .cpp, .go, .rs, .sql, etc.)",
            type=["py", "js", "jsx", "ts", "tsx", "java", "c", "cpp", "h", "hpp", "cs", "go", "rs", "php", "rb", "swift", "kt", "sql", "sh"],
            accept_multiple_files=True,
        )
        if st.button("🚀 Analyze Uploaded Files", type="primary") and uploaded_files:
            results = []
            progress_bar = st.progress(0, text="Auditing uploaded files...")
            llm_inst = get_llm_client(force_mock=not has_live_key)
            runner = AnalysisRunner(
                use_ai=use_ai,
                sanitize=sanitize_pii,
                llm_client=llm_inst,
                cache=cache,
                suppressed_rules=active_suppressed_rules,
            )

            for idx, uf in enumerate(uploaded_files):
                content = uf.read().decode("utf-8", errors="replace")
                r = runner.analyze_snippet(
                    content,
                    label=uf.name,
                    suppressed_rules=active_suppressed_rules,
                )
                results.append(r)
                progress_bar.progress((idx + 1) / len(uploaded_files), text=f"Auditing {uf.name}...")

            progress_bar.empty()
            st.session_state.analysis_results = results
            st.toast(f"Batch analysis complete for {len(results)} file(s)!", icon="🎉")

    if st.session_state.analysis_results:
        batch_results = st.session_state.analysis_results
        st.markdown("---")
        st.markdown("### 📋 Multi-Language Scan Summary")

        df_summary = build_summary_dataframe(batch_results, min_score=min_score)
        total_scanned = len(batch_results)
        passed_count = sum(1 for r in batch_results if r.overall_score >= min_score)
        avg_score = sum(r.overall_score for r in batch_results) / max(1, total_scanned)
        total_vulns = sum(len(r.vulnerabilities) for r in batch_results)

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total Files", total_scanned)
        m2.metric("Average Score", f"{avg_score:.1f}/100")
        m3.metric("Passed Gate", f"{passed_count} ({passed_count/total_scanned*100:.0f}%)")
        m4.metric("Total SAST Flaws", total_vulns, delta=None if total_vulns == 0 else "-Risks")

        st.dataframe(df_summary, use_container_width=True, hide_index=True)

        with st.expander("🔍 Per-Module Drill-Down & SAST Findings", expanded=False):
            for r in batch_results:
                fname = Path(r.file_path).name
                gate_badge, _ = get_gate_status(r.overall_score, min_score)
                delta_str = f"+{r.autofix.score_delta:.1f}%" if r.autofix and r.autofix.score_delta > 0 else "0.0%"
                st.markdown(f"#### `{fname}` — {get_language_badge(r.language)} ({get_risk_badge(r.risk_category)})")
                st.caption(f"Lines: {r.total_lines} | Cyclomatic: {r.cyclomatic_complexity} | Cognitive: {r.cognitive_complexity} | Vulnerabilities: **{len(r.vulnerabilities)}** | Security Score: **{r.security_score:.1f}%** | {gate_badge}")

                if r.vulnerabilities:
                    st.write("**🚨 Detected Security Vulnerabilities:**")
                    for v in r.vulnerabilities:
                        st.caption(f"- [{v.severity}] **{v.rule_id} ({v.cwe_id})** at line {v.line}: {v.title}\n  *{v.remediation}*")

                if r.autofix and r.autofix.score_delta > 0:
                    st.success(f"**Verified Auto-Fix Available:** `{r.overall_score:.1f}% -> {r.autofix.projected_score:.1f}% ({delta_str})`")
                    st.code(r.autofix.refactored_code, language=r.language)
                st.markdown("---")


# ===========================================================================
# TAB 3: 🪐 3D Interactive Analytics (Complexity & Vulnerability Cubes)
# ===========================================================================
with tab3:
    st.markdown("#### Interactive 3D Complexity & Vulnerability Analytics")

    combined = list(st.session_state.analysis_results)
    if st.session_state.snippet_result:
        combined.append(st.session_state.snippet_result)

    if not combined:
        st.info("💡 Run an analysis on a snippet or repository in Tab 1 or Tab 2 to populate 3D visualizations.")
    else:
        # 1. Hero 3D Interactive Complexity Cube with Trajectory Vectors
        st.markdown("##### 🪐 3D Complexity Cube (`go.Scatter3d`) with Auto-Fix Trajectories")
        st.caption("Rotate, zoom, and inspect every module plotted in 3D space: **X = Cyclomatic**, **Y = Cognitive**, **Z = Nesting Depth**, **Color = Health Score**.")
        fig_3d = build_3d_complexity_cube(combined)
        st.plotly_chart(fig_3d, use_container_width=True)

        st.markdown("---")

        # 2. 3D Vulnerability Cube
        st.markdown("##### 🛡️ 3D Security Posture Cube (`go.Scatter3d`)")
        st.caption("3D security mapping: **X = Cyclomatic**, **Y = Cognitive**, **Z = Vulnerabilities**, **Color = Security Score**.")
        fig_sec_3d = build_3d_vulnerability_cube(combined)
        st.plotly_chart(fig_sec_3d, use_container_width=True)

        st.markdown("---")

        # 3. 2D Supporting Analytics
        c_donut, c_risk = st.columns(2)

        with c_donut:
            st.markdown("##### 🌐 Polyglot Language Breakdown")
            lang_counts: Dict[str, int] = {}
            for item in combined:
                lang_counts[item.language.capitalize()] = lang_counts.get(item.language.capitalize(), 0) + 1

            fig_donut = px.pie(
                names=list(lang_counts.keys()),
                values=list(lang_counts.values()),
                hole=0.45,
                color_discrete_sequence=px.colors.qualitative.Prism,
            )
            fig_donut.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font={"color": "#94a3b8"},
                height=320,
                margin=dict(t=20, b=20, l=20, r=20),
            )
            st.plotly_chart(fig_donut, use_container_width=True)

        with c_risk:
            st.markdown("##### 🛡️ Risk Tier Classification")
            risk_dist = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
            for item in combined:
                risk_dist[item.risk_category] = risk_dist.get(item.risk_category, 0) + 1

            fig_risk = px.bar(
                x=list(risk_dist.keys()),
                y=list(risk_dist.values()),
                labels={"x": "Risk Category", "y": "Module Count"},
                color=list(risk_dist.keys()),
                color_discrete_map={
                    "LOW": "#10b981",
                    "MEDIUM": "#f59e0b",
                    "HIGH": "#ef4444",
                    "CRITICAL": "#f43f5e",
                },
            )
            fig_risk.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font={"color": "#94a3b8"},
                height=320,
                showlegend=False,
                margin=dict(t=20, b=30, l=30, r=20),
            )
            st.plotly_chart(fig_risk, use_container_width=True)


# ===========================================================================
# TAB 4: Export Reports & CI/CD Artifacts
# ===========================================================================
with tab4:
    st.markdown("#### Export Executive Audit Reports, SARIF & CI/CD Artifacts")

    export_items = list(st.session_state.analysis_results)
    if st.session_state.snippet_result:
        export_items.append(st.session_state.snippet_result)

    if not export_items:
        st.info("💡 Run an analysis on code or repositories to generate exportable reports.")
    else:
        st.write(f"Ready to export **{len(export_items)}** analysed module(s) with verified auto-fixes and SAST findings.")

        col_sarif, col_json, col_md = st.columns(3)

        with col_sarif:
            st.markdown("##### 🛡️ SARIF 2.1.0 Security Report")
            st.caption("Standard OASIS SARIF format compatible with GitHub Code Scanning, GitLab SAST & SonarQube.")
            sarif_data = generate_sarif_report(export_items)
            sarif_blob = json.dumps(sarif_data, indent=2)

            st.download_button(
                label="📥 Download SARIF Report",
                data=sarif_blob,
                file_name=f"security_audit_{datetime.now():%Y%m%d_%H%M%S}.sarif",
                mime="application/sarif+json",
                use_container_width=True,
            )

        with col_json:
            st.markdown("##### 📦 Structured JSON CI/CD Artifact")
            st.caption("Machine-readable JSON containing metrics, Big-O estimates, smells, and auto-fix patches.")
            json_blob = generate_json_report(export_items, min_score=min_score)

            st.download_button(
                label="📥 Download JSON Report",
                data=json_blob,
                file_name=f"complexity_audit_{datetime.now():%Y%m%d_%H%M%S}.json",
                mime="application/json",
                use_container_width=True,
            )

        with col_md:
            st.markdown("##### 📄 Executive Markdown Report")
            st.caption("Human-readable GitHub Flavored Markdown for Pull Request summaries and verified score deltas.")
            md_blob = generate_markdown_report(export_items, min_score=min_score)

            st.download_button(
                label="📥 Download Markdown Report",
                data=md_blob,
                file_name=f"complexity_audit_{datetime.now():%Y%m%d_%H%M%S}.md",
                mime="text/markdown",
                use_container_width=True,
            )

        with st.expander("Inspect Generated Markdown Report", expanded=False):
            st.markdown(md_blob)
