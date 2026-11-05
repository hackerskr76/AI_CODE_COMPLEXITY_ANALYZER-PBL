"""UI utility functions, 3D Plotly visualizers, and report generators for Streamlit."""

from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import plotly.graph_objects as go

from src.analyzer.schemas import AutoFixResult, FileAnalysisResult, VulnerabilityFinding


def safe_html(text: Any) -> str:
    """Escape arbitrary text for secure embedding in HTML (preventing CWE-79 UI XSS)."""
    return html.escape(str(text) if text is not None else "")


# Map of supported programming languages to UI badges and icons
LANGUAGE_BADGES: Dict[str, str] = {
    "python": "🐍 Python",
    "javascript": "🟨 JavaScript",
    "typescript": "🔷 TypeScript",
    "jsx": "⚛️ React JSX",
    "tsx": "⚛️ React TSX",
    "java": "☕ Java",
    "c": "🔹 C",
    "cpp": "⚙️ C++",
    "csharp": "🟩 C#",
    "go": "🐹 Go",
    "rust": "🦀 Rust",
    "php": "🐘 PHP",
    "ruby": "💎 Ruby",
    "swift": "🕊️ Swift",
    "kotlin": "🟣 Kotlin",
    "sql": "🗄️ SQL",
    "shell": "🐚 Shell",
}

# Multi-language sample code snippets demonstrating OWASP vulnerabilities and complexity
MULTI_LANGUAGE_TEMPLATES: Dict[str, str] = {
    "Python": '''import subprocess
import os

def authenticate_and_sync(user_id: str, token: str, sync_mode: str = "full", payload: str = ""):
    api_key = "sk_live_981273918237918273"
    auth_service = "192.168.1.25"
    admin_contact = "security-ops@enterprise.corp"

    if not token or len(token) < 16:
        raise ValueError("Invalid authentication token format")

    # CWE-78: Command Injection via shell=True
    subprocess.run(f"echo Syncing user {user_id}", shell=True)

    # CWE-95: Insecure Dynamic Code Execution
    if payload:
        eval(payload)

    retry_count = 0
    records_synced = []

    # CWE-89: SQL Injection in N+1 Query Loop
    while retry_count < 3:
        try:
            if sync_mode == "full":
                for batch in range(10):
                    if batch % 2 == 0:
                        # Raw f-string SQL query inside loop:
                        user_record = db.query(f"SELECT * FROM users WHERE batch_id = {batch}")
                        records_synced.append(user_record)
                    else:
                        continue
            elif sync_mode == "delta":
                records_synced.append("delta_batch")
            break
        except ConnectionError:
            retry_count += 1
            if retry_count >= 3:
                return None

    return {"status": "success", "count": len(records_synced)}
''',
    "JavaScript / TypeScript": '''// Authentication, XSS & N+1 HTTP Bottleneck Service
import axios from "axios";
import child_process from "child_process";

const API_KEY = "sk_live_js_998127391829381";
const DB_HOST = "10.0.4.12";

// CWE-79: Unsafe dynamic DOM rendering
export function renderUserProfile(container, userInput) {
    container.innerHTML = "<div>User Profile: " + userInput + "</div>";
}

export async function processUserRequests(requests, options = {}) {
    const results = [];
    
    // CWE-78: Command execution
    if (options.cmd) {
        child_process.exec(options.cmd);
    }
    
    // N+1 Synchronous HTTP call inside iteration:
    for (const req of requests) {
        if (req.isValid && req.token) {
            try {
                if (options.priority === "high") {
                    const res = await axios.post("https://api.internal/v1/urgent", { data: req });
                    results.push(res.data);
                } else if (options.priority === "low") {
                    results.push({ deferred: true, id: req.id });
                } else {
                    const fallback = await axios.post("https://api.internal/v1/standard", { data: req });
                    results.push(fallback.data);
                }
            } catch (err) {
                console.error("Failed to process request:", err);
            }
        } else {
            results.push({ error: "Invalid payload format" });
        }
    }
    return results;
}
''',
    "Java": '''package com.enterprise.security;

import java.util.*;
import java.io.*;

public class AccountManager {
    private static final String SECRET_KEY = "sk_live_java_1928374918237";
    private final String dbEndpoint = "172.16.0.45";

    public List<String> validateAndEnroll(List<Map<String, String>> accounts, boolean strictMode) throws Exception {
        List<String> enrolled = new ArrayList<>();

        for (Map<String, String> acc : accounts) {
            if (acc.containsKey("id") && acc.get("id") != null) {
                if (strictMode) {
                    if (acc.containsKey("verified") && "true".equals(acc.get("verified"))) {
                        // CWE-89: SQL Injection via String Concatenation
                        String query = "SELECT verified FROM audit_log WHERE acc_id = '" + acc.get("id") + "'";
                        
                        // CWE-78: Direct Process Execution
                        Runtime.getRuntime().exec("log_audit.sh " + acc.get("id"));
                        enrolled.add(acc.get("id"));
                    }
                }
            }
        }
        return enrolled;
    }
}
''',
}


def get_language_badge(language: str) -> str:
    """Return formatted emoji badge for a given programming language identifier."""
    return LANGUAGE_BADGES.get(language.lower(), f"📄 {language.capitalize()}")


def get_risk_badge(risk_category: str) -> str:
    """Return visual status indicator corresponding to risk tier."""
    mapping = {
        "LOW": "🟢 LOW RISK",
        "MEDIUM": "🟡 MEDIUM RISK",
        "HIGH": "🔴 HIGH RISK",
        "CRITICAL": "🔥 CRITICAL DEBT",
    }
    return mapping.get(risk_category.upper(), "⚪ UNKNOWN")


def get_security_badge(security_score: float) -> str:
    """Return visual status badge for SAST security score."""
    if security_score >= 85.0:
        return f"🛡️ SECURE ({security_score:.1f}%)"
    if security_score >= 65.0:
        return f"⚠️ MEDIUM RISK ({security_score:.1f}%)"
    if security_score >= 40.0:
        return f"🚨 HIGH RISK ({security_score:.1f}%)"
    return f"🔥 CRITICAL RISK ({security_score:.1f}%)"


def get_severity_badge(severity: str) -> str:
    """Return colored pill badge for vulnerability severity tier."""
    mapping = {
        "CRITICAL": "🔥 CRITICAL",
        "HIGH": "🔴 HIGH",
        "MEDIUM": "🟡 MEDIUM",
        "LOW": "🔵 LOW",
        "INFO": "⚪ INFO",
    }
    return mapping.get(severity.upper(), "⚪ UNKNOWN")


def get_gate_status(score: float, min_score: int) -> Tuple[str, bool]:
    """Evaluate whether an overall score passes the CI/CD Quality Gate."""
    passed = score >= min_score
    badge = f"✅ PASS (>={min_score})" if passed else f"❌ FAIL (<{min_score})"
    return badge, passed


def build_summary_dataframe(results: List[FileAnalysisResult], min_score: int = 65) -> pd.DataFrame:
    """Construct an aggregated pandas DataFrame representing multi-file scan findings."""
    records = []
    for r in results:
        gate_badge, _ = get_gate_status(r.overall_score, min_score)
        records.append({
            "File": Path(r.file_path).name,
            "Language": get_language_badge(r.language),
            "SLOC": r.total_lines,
            "Code Lines": r.code_lines,
            "Comment %": f"{r.comment_density:.1f}%",
            "Max Depth": r.max_nesting_depth,
            "Cyclomatic": r.cyclomatic_complexity,
            "Cognitive": r.cognitive_complexity,
            "Vulnerabilities": len(r.vulnerabilities),
            "Security Score": f"{r.security_score:.1f}%",
            "Health Score": f"{r.overall_score:.1f}%",
            "Risk Tier": get_risk_badge(r.risk_category),
            "Quality Gate": gate_badge,
            "Cached": "⚡ HIT" if r.cache_hit else "⏳ MISS",
        })
    return pd.DataFrame(records)


def build_vulnerability_dataframe(vulnerabilities: List[VulnerabilityFinding]) -> pd.DataFrame:
    """Build a structured dataframe of detected SAST security vulnerabilities."""
    records = []
    for v in vulnerabilities:
        records.append({
            "Severity": get_severity_badge(v.severity),
            "Rule ID": v.rule_id,
            "CWE": v.cwe_id,
            "OWASP Category": v.owasp_category,
            "Line": v.line,
            "Title": v.title,
            "Offending Snippet": v.snippet,
            "Remediation Guidance": v.remediation,
        })
    return pd.DataFrame(records)


def build_3d_complexity_cube(
    results: List[FileAnalysisResult],
    autofix_result: Optional[AutoFixResult] = None,
) -> go.Figure:
    """Generate an interactive Plotly 3D scatter visualization."""
    fig = go.Figure()

    if not results:
        fig.update_layout(
            scene=dict(
                xaxis_title="McCabe Cyclomatic",
                yaxis_title="Cognitive Complexity",
                zaxis_title="Max Nesting Depth",
            ),
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
        )
        return fig

    x_vals = [r.cyclomatic_complexity for r in results]
    y_vals = [r.cognitive_complexity for r in results]
    z_vals = [r.max_nesting_depth for r in results]
    scores = [r.overall_score for r in results]
    labels = [Path(r.file_path).name for r in results]
    langs = [r.language for r in results]

    hover_texts = [
        f"<b>{name}</b> ({lang.capitalize()})<br>"
        f"Cyclomatic: {cyclo}<br>"
        f"Cognitive: {cog}<br>"
        f"Max Nesting: {nest}<br>"
        f"Health Score: {score:.1f}%"
        for name, lang, cyclo, cog, nest, score in zip(labels, langs, x_vals, y_vals, z_vals, scores)
    ]

    fig.add_trace(go.Scatter3d(
        x=x_vals,
        y=y_vals,
        z=z_vals,
        mode="markers+text",
        marker=dict(
            size=11,
            color=scores,
            colorscale=[[0.0, "#ef4444"], [0.5, "#f59e0b"], [1.0, "#10b981"]],
            cmin=0,
            cmax=100,
            opacity=0.9,
            colorbar=dict(title="Health Score %", len=0.75, thickness=16),
            line=dict(color="#38bdf8", width=1.5),
        ),
        text=labels,
        textposition="top center",
        hoverinfo="text",
        hovertext=hover_texts,
        name="Analyzed Modules",
    ))

    # Add Auto-Fix before/after vector arrow if available
    if autofix_result:
        orig_cyclo = autofix_result.original_metrics.get("cyclomatic", 1)
        orig_cog = autofix_result.original_metrics.get("cognitive", 0)
        orig_nest = autofix_result.original_metrics.get("nesting", 0)

        fix_cyclo = autofix_result.fixed_metrics.get("cyclomatic", 1)
        fix_cog = autofix_result.fixed_metrics.get("cognitive", 0)
        fix_nest = autofix_result.fixed_metrics.get("nesting", 0)

        fig.add_trace(go.Scatter3d(
            x=[orig_cyclo, fix_cyclo],
            y=[orig_cog, fix_cog],
            z=[orig_nest, fix_nest],
            mode="lines+markers",
            line=dict(color="#22c55e", width=6, dash="dash"),
            marker=dict(size=[12, 14], color=["#ef4444", "#22c55e"], symbol=["circle", "diamond"]),
            name=f"Auto-Fix Vector (+{autofix_result.score_delta:.1f}%)",
            hoverinfo="text",
            hovertext=[
                f"<b>Original (Pre-Fix)</b><br>Score: {autofix_result.original_score:.1f}%",
                f"<b>Hardened (Post-Fix)</b><br>Score: {autofix_result.projected_score:.1f}%",
            ],
        ))

    fig.update_layout(
        scene=dict(
            xaxis=dict(title="McCabe Cyclomatic", backgroundcolor="rgba(15, 23, 42, 0.4)", gridcolor="#334155"),
            yaxis=dict(title="Cognitive Complexity", backgroundcolor="rgba(15, 23, 42, 0.4)", gridcolor="#334155"),
            zaxis=dict(title="Max Nesting Depth", backgroundcolor="rgba(15, 23, 42, 0.4)", gridcolor="#334155"),
            camera=dict(eye=dict(x=1.6, y=1.6, z=1.2)),
        ),
        margin=dict(l=0, r=0, b=0, t=30),
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        legend=dict(x=0.02, y=0.98, bgcolor="rgba(15, 23, 42, 0.8)"),
    )
    return fig


def build_3d_vulnerability_cube(results: List[FileAnalysisResult]) -> go.Figure:
    """Generate a 3D Plotly scatter cube: X=Cyclomatic, Y=Cognitive, Z=Vulnerabilities."""
    fig = go.Figure()

    if not results:
        fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)")
        return fig

    x_vals = [r.cyclomatic_complexity for r in results]
    y_vals = [r.cognitive_complexity for r in results]
    z_vals = [len(r.vulnerabilities) for r in results]
    sec_scores = [r.security_score for r in results]
    labels = [Path(r.file_path).name for r in results]

    hover_texts = [
        f"<b>{name}</b><br>"
        f"Cyclomatic: {cyclo}<br>"
        f"Cognitive: {cog}<br>"
        f"Vulnerabilities: {vulns}<br>"
        f"Security Score: {score:.1f}%"
        for name, cyclo, cog, vulns, score in zip(labels, x_vals, y_vals, z_vals, sec_scores)
    ]

    fig.add_trace(go.Scatter3d(
        x=x_vals,
        y=y_vals,
        z=z_vals,
        mode="markers+text",
        marker=dict(
            size=12,
            color=sec_scores,
            colorscale=[[0.0, "#dc2626"], [0.5, "#f59e0b"], [1.0, "#10b981"]],
            cmin=0,
            cmax=100,
            colorbar=dict(title="Security Score %", len=0.75, thickness=16),
            line=dict(color="#a855f7", width=2),
        ),
        text=labels,
        textposition="top center",
        hoverinfo="text",
        hovertext=hover_texts,
        name="Security Posture",
    ))

    fig.update_layout(
        scene=dict(
            xaxis=dict(title="Cyclomatic Complexity", backgroundcolor="rgba(15, 23, 42, 0.4)", gridcolor="#334155"),
            yaxis=dict(title="Cognitive Complexity", backgroundcolor="rgba(15, 23, 42, 0.4)", gridcolor="#334155"),
            zaxis=dict(title="SAST Vulnerability Count", backgroundcolor="rgba(15, 23, 42, 0.4)", gridcolor="#334155"),
            camera=dict(eye=dict(x=1.7, y=1.7, z=1.3)),
        ),
        margin=dict(l=0, r=0, b=0, t=30),
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
    )
    return fig


def get_3d_gyroscope_html() -> str:
    """Return the 3D rotating quantum gyroscope HTML/CSS animation widget."""
    return """
    <div class="gyro-loader-wrapper">
        <div class="gyro-scene">
            <div class="gyro-core"></div>
            <div class="gyro-ring ring-1"></div>
            <div class="gyro-ring ring-2"></div>
            <div class="gyro-ring ring-3"></div>
            <div class="gyro-ring ring-4"></div>
            <div class="gyro-laser-line"></div>
        </div>
        <div class="gyro-text-box">
            <span class="gyro-brand">QUANTUM AST PARSER ACTIVE</span>
            <div class="gyro-stages">
                <span class="stage-item active">🔍 [1/4] Parsing Polyglot AST & Structural Graph</span>
                <span class="stage-item active">🛡️ [2/4] Running OWASP Top 10 & CWE Vulnerability Scan</span>
                <span class="stage-item active">🔒 [3/4] Scrubbing PII Secrets & Checking SOLID / I/O Bottlenecks</span>
                <span class="stage-item active">🔧 [4/4] Synthesizing Auto-Patch & Verifying +Score% Boost</span>
            </div>
        </div>
    </div>

    <style>
    .gyro-loader-wrapper {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        padding: 2.2rem 1.5rem;
        background: radial-gradient(circle at center, rgba(15, 23, 42, 0.85) 0%, rgba(2, 6, 23, 0.95) 100%);
        border: 1px solid rgba(56, 189, 248, 0.35);
        border-radius: 16px;
        box-shadow: 0 0 35px rgba(56, 189, 248, 0.25), inset 0 0 20px rgba(168, 85, 247, 0.15);
        margin: 1.5rem 0;
        perspective: 900px;
        position: relative;
        overflow: hidden;
    }
    .gyro-scene {
        position: relative;
        width: 140px;
        height: 140px;
        transform-style: preserve-3d;
        animation: scene-float 4s ease-in-out infinite alternate;
    }
    .gyro-core {
        position: absolute;
        top: 50%;
        left: 50%;
        width: 22px;
        height: 22px;
        margin: -11px 0 0 -11px;
        background: radial-gradient(circle, #38bdf8 0%, #a855f7 70%, transparent 100%);
        border-radius: 50%;
        box-shadow: 0 0 25px #38bdf8, 0 0 45px #a855f7;
    }
    .gyro-ring {
        position: absolute;
        border-radius: 50%;
        border-style: solid;
        box-sizing: border-box;
    }
    .ring-1 {
        width: 60px;
        height: 60px;
        top: 40px;
        left: 40px;
        border-width: 3px;
        border-color: #38bdf8 transparent #38bdf8 transparent;
        animation: spin-r1 2.2s linear infinite;
    }
    .ring-2 {
        width: 90px;
        height: 90px;
        top: 25px;
        left: 25px;
        border-width: 3px;
        border-color: transparent #a855f7 transparent #a855f7;
        animation: spin-r2 3.2s linear infinite;
    }
    .ring-3 {
        width: 120px;
        height: 120px;
        top: 10px;
        left: 10px;
        border-width: 2px;
        border-color: #22c55e transparent #22c55e transparent;
        animation: spin-r3 4.2s linear infinite;
    }
    .ring-4 {
        width: 140px;
        height: 140px;
        top: 0px;
        left: 0px;
        border-width: 1px;
        border-color: rgba(244, 63, 94, 0.7) transparent rgba(244, 63, 94, 0.7) transparent;
        animation: spin-r1 5s linear infinite reverse;
    }
    .gyro-laser-line {
        position: absolute;
        left: 0;
        right: 0;
        height: 2px;
        background: linear-gradient(90deg, transparent 0%, #38bdf8 50%, transparent 100%);
        box-shadow: 0 0 12px #38bdf8;
        animation: laser-scan 2.4s ease-in-out infinite;
    }
    .gyro-text-box {
        margin-top: 1.2rem;
        text-align: center;
    }
    .gyro-brand {
        display: block;
        font-family: 'JetBrains Mono', 'Fira Code', monospace;
        font-size: 0.92rem;
        font-weight: 700;
        letter-spacing: 0.16em;
        color: #38bdf8;
        text-shadow: 0 0 10px rgba(56, 189, 248, 0.6);
        margin-bottom: 0.5rem;
    }
    .gyro-stages {
        display: flex;
        flex-direction: column;
        gap: 0.35rem;
        align-items: center;
    }
    .stage-item {
        font-size: 0.82rem;
        color: #cbd5e1;
        font-family: 'JetBrains Mono', monospace;
    }
    @keyframes spin-r1 {
        0% { transform: rotateX(0deg) rotateY(0deg) rotateZ(0deg); }
        100% { transform: rotateX(360deg) rotateY(180deg) rotateZ(360deg); }
    }
    @keyframes spin-r2 {
        0% { transform: rotateX(45deg) rotateY(0deg) rotateZ(0deg); }
        100% { transform: rotateX(45deg) rotateY(360deg) rotateZ(180deg); }
    }
    @keyframes spin-r3 {
        0% { transform: rotateX(0deg) rotateY(60deg) rotateZ(0deg); }
        100% { transform: rotateX(180deg) rotateY(60deg) rotateZ(360deg); }
    }
    @keyframes laser-scan {
        0% { top: 0px; opacity: 0.2; }
        50% { top: 140px; opacity: 0.9; }
        100% { top: 0px; opacity: 0.2; }
    }
    @keyframes scene-float {
        0% { transform: translateY(0px) rotateX(10deg); }
        100% { transform: translateY(-8px) rotateX(-10deg); }
    }
    </style>
    """


def get_fullscreen_3d_cyber_grid_html() -> str:
    """Return full-screen hardware-accelerated 3D cyber grid perspective background."""
    return """
    <div class="cyber-3d-scene" aria-hidden="true">
        <div class="orb-3d orb-1"></div>
        <div class="orb-3d orb-2"></div>
        <div class="cyber-3d-grid"></div>
    </div>
    <style>
    .cyber-3d-scene {
        position: fixed;
        top: 0;
        left: 0;
        width: 100vw;
        height: 100vh;
        pointer-events: none;
        z-index: 0;
        overflow: hidden;
        perspective: 700px;
        background: #020617;
    }
    .cyber-3d-grid {
        position: absolute;
        width: 250vw;
        height: 250vh;
        left: -75vw;
        bottom: -60vh;
        transform: rotateX(68deg);
        transform-origin: center bottom;
        background-image:
            linear-gradient(rgba(56, 189, 248, 0.18) 1px, transparent 1px),
            linear-gradient(90deg, rgba(56, 189, 248, 0.18) 1px, transparent 1px);
        background-size: 50px 50px;
        background-position: center center;
        mask-image: radial-gradient(circle at center 60%, rgba(0, 0, 0, 0.95) 0%, transparent 80%);
        -webkit-mask-image: radial-gradient(circle at center 60%, rgba(0, 0, 0, 0.95) 0%, transparent 80%);
        animation: moveGrid3D 16s linear infinite;
    }
    .orb-3d {
        position: absolute;
        border-radius: 50%;
        filter: blur(90px);
        opacity: 0.45;
        mix-blend-mode: screen;
        pointer-events: none;
    }
    .orb-3d.orb-1 {
        width: 520px;
        height: 520px;
        top: -80px;
        left: 10%;
        background: radial-gradient(circle, #38bdf8 0%, transparent 70%);
        animation: floatOrb3D 14s ease-in-out infinite alternate;
    }
    .orb-3d.orb-2 {
        width: 480px;
        height: 480px;
        bottom: 40px;
        right: 8%;
        background: radial-gradient(circle, #a855f7 0%, transparent 70%);
        animation: floatOrb3D 18s ease-in-out infinite alternate-reverse;
    }
    @keyframes moveGrid3D {
        0% { transform: rotateX(68deg) translateY(0); }
        100% { transform: rotateX(68deg) translateY(50px); }
    }
    @keyframes floatOrb3D {
        0% { transform: translate(0, 0) scale(1); }
        50% { transform: translate(40px, 30px) scale(1.12); }
        100% { transform: translate(-30px, 50px) scale(0.95); }
    }
    </style>
    """


# Backward compatible alias
get_fullscreen_3d_background_html = get_fullscreen_3d_cyber_grid_html


def generate_json_report(results: List[FileAnalysisResult], min_score: int = 65) -> str:
    """Generate structured JSON artifact of the complete analysis and security audit."""
    passed_count = sum(1 for r in results if r.overall_score >= min_score)
    failed_count = len(results) - passed_count
    total_vulns = sum(len(r.vulnerabilities) for r in results)

    payload = {
        "audit_version": "2.5.0-polyglot-sast",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "summary": {
            "total_modules": len(results),
            "passed_gate": passed_count,
            "failed_gate": failed_count,
            "gate_threshold": min_score,
            "total_vulnerabilities": total_vulns,
        },
        "modules": [r.model_dump() for r in results],
    }
    return json.dumps(payload, indent=2)


def generate_sarif_report(results: List[FileAnalysisResult]) -> Dict[str, Any]:
    """Generate SARIF 2.1.0 standard security format for GitHub/GitLab integration."""
    rules_dict: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    for res in results:
        for v in res.vulnerabilities:
            if v.rule_id not in rules_dict:
                rules_dict[v.rule_id] = {
                    "id": v.rule_id,
                    "name": v.title,
                    "shortDescription": {"text": v.title},
                    "fullDescription": {"text": v.description},
                    "help": {"text": v.remediation},
                    "properties": {
                        "cwe": v.cwe_id,
                        "owasp": v.owasp_category,
                        "severity": v.severity,
                    },
                }

            level = "error" if v.severity.upper() in ("CRITICAL", "HIGH") else "warning" if v.severity.upper() == "MEDIUM" else "note"

            sarif_results.append({
                "ruleId": v.rule_id,
                "level": level,
                "message": {"text": f"{v.title}: {v.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": res.file_path},
                            "region": {"startLine": v.line, "snippet": {"text": v.snippet}},
                        }
                    }
                ],
            })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Polyglot-SAST-Complexity-Engine",
                        "semanticVersion": "2.5.0",
                        "rules": list(rules_dict.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def generate_markdown_report(results: List[FileAnalysisResult], min_score: int = 65) -> str:
    """Generate executive Markdown audit report."""
    total = len(results)
    passed = sum(1 for r in results if r.overall_score >= min_score)
    failed = total - passed
    avg_score = (sum(r.overall_score for r in results) / max(1, total)) if total > 0 else 0.0
    total_vulns = sum(len(r.vulnerabilities) for r in results)

    lines = [
        "# 🧬 AI Code Complexity & Quality Gate Audit",
        f"*Generated on: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}*",
        "",
        "## 📊 Executive Summary Table",
        f"- **Total Modules Audited:** `{total}`",
        f"- **CI/CD Quality Gate Status:** `{passed}/{total}` passed (`{failed}` failed, threshold: `{min_score}%`)",
        f"- **Average Health Score:** `{avg_score:.1f}%`",
        f"- **Total SAST Vulnerabilities Found:** `{total_vulns}`",
        "",
        "| File | Language | SLOC | Cyclomatic | Cognitive | Vulnerabilities | Health Score | Verdict |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for r in results:
        fname = Path(r.file_path).name
        gate_badge = "PASS" if r.overall_score >= min_score else "FAIL"
        lines.append(
            f"| `{fname}` | {r.language.capitalize()} | {r.total_lines} | "
            f"{r.cyclomatic_complexity} | {r.cognitive_complexity} | "
            f"{len(r.vulnerabilities)} | {r.overall_score:.1f}% | `{gate_badge}` |"
        )

    lines.extend([
        "",
        "## 🛡️ Security Vulnerability Ledger",
        "| File | Rule ID | CWE | Severity | Line | Title |",
        "| :--- | :--- | :--- | :---: | :---: | :--- |",
    ])

    for r in results:
        for v in r.vulnerabilities:
            fname = Path(r.file_path).name
            lines.append(f"| `{fname}` | `{v.rule_id}` | `{v.cwe_id}` | **{v.severity}** | {v.line} | {v.title} |")

    lines.extend([
        "",
        "---",
        "*Report synthesized by AI Complexity & Security Analyzer.*",
    ])

    return "\n".join(lines)
