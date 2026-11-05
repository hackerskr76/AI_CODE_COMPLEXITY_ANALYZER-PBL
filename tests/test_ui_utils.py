"""Unit tests for UI utilities, 3D Plotly generators, and report generation."""

import json
from src.analyzer.schemas import FileAnalysisResult, FunctionMetric, HybridScoreResult
from src.ui.utils import (
    build_3d_complexity_cube,
    build_summary_dataframe,
    generate_json_report,
    generate_markdown_report,
    get_3d_gyroscope_html,
    get_fullscreen_3d_cyber_grid_html,
    get_gate_status,
    get_language_badge,
    get_risk_badge,
)


def _create_sample_result(path: str, score: float, lang: str = "python") -> FileAnalysisResult:
    return FileAnalysisResult(
        file_path=path,
        language=lang,
        total_lines=45,
        code_lines=35,
        comment_lines=5,
        comment_density=11.1,
        max_nesting_depth=2,
        functions=[
            FunctionMetric(
                name="sample_fn",
                start_line=1,
                end_line=10,
                cyclomatic_complexity=2,
                cognitive_complexity=1,
            )
        ],
        overall_score=score,
        cyclomatic_complexity=2,
        cognitive_complexity=1,
        risk_category="LOW" if score >= 80 else "MEDIUM" if score >= 50 else "HIGH",
        sanitized=True,
        ai_enabled=False,
    )


def test_get_language_badge():
    """Verify badge formatting for various languages."""
    assert "Python" in get_language_badge("python")
    assert "JavaScript" in get_language_badge("javascript")
    assert "Rust" in get_language_badge("rust")


def test_get_risk_badge():
    """Verify risk badge emojis."""
    assert "🟢" in get_risk_badge("LOW")
    assert "🟡" in get_risk_badge("MEDIUM")
    assert "🔴" in get_risk_badge("HIGH")
    assert "🔥" in get_risk_badge("CRITICAL")


def test_get_gate_status():
    """Verify CI/CD Quality Gate pass/fail determination."""
    pass_badge, passed = get_gate_status(85.0, 65)
    assert passed is True
    assert "PASS" in pass_badge

    fail_badge, failed = get_gate_status(55.0, 65)
    assert failed is False
    assert "FAIL" in fail_badge


def test_build_summary_dataframe():
    """Verify dataframe construction from analysis results."""
    results = [
        _create_sample_result("module_a.py", 90.0, "python"),
        _create_sample_result("module_b.ts", 60.0, "typescript"),
    ]
    df = build_summary_dataframe(results, min_score=65)

    assert len(df) == 2
    assert "File" in df.columns
    assert "Language" in df.columns
    assert "Health Score" in df.columns
    assert "Quality Gate" in df.columns


def test_build_3d_complexity_cube():
    """Verify 3D Plotly Complexity Cube generation."""
    results = [
        _create_sample_result("module_a.py", 90.0, "python"),
        _create_sample_result("module_b.ts", 45.0, "typescript"),
    ]
    fig = build_3d_complexity_cube(results)

    assert fig is not None
    assert len(fig.data) == 1
    assert fig.data[0].type == "scatter3d"
    assert len(fig.data[0].x) == 2


def test_get_3d_gyroscope_html():
    """Verify 3D quantum gyroscope HTML output."""
    html = get_3d_gyroscope_html()
    assert "gyro-loader-wrapper" in html
    assert "gyro-ring" in html
    assert "QUANTUM AST PARSER ACTIVE" in html


def test_get_fullscreen_3d_cyber_grid_html():
    """Verify full-screen 3D cyber grid and perspective scene HTML."""
    html = get_fullscreen_3d_cyber_grid_html()
    assert "cyber-3d-scene" in html
    assert "cyber-3d-grid" in html
    assert "orb-3d" in html
    assert "moveGrid3D" in html


def test_generate_json_report():
    """Verify valid JSON artifact generation."""
    results = [
        _create_sample_result("app.py", 88.0, "python"),
        _create_sample_result("util.js", 40.0, "javascript"),
    ]
    json_str = generate_json_report(results, min_score=65)
    payload = json.loads(json_str)

    assert "audit_version" in payload
    assert payload["summary"]["total_modules"] == 2
    assert payload["summary"]["passed_gate"] == 1
    assert payload["summary"]["failed_gate"] == 1
    assert len(payload["modules"]) == 2


def test_generate_markdown_report():
    """Verify executive Markdown report generation."""
    results = [
        _create_sample_result("core.py", 95.0, "python"),
    ]
    md_str = generate_markdown_report(results, min_score=65)

    assert "# 🧬 AI Code Complexity & Quality Gate Audit" in md_str
    assert "Executive Summary Table" in md_str
    assert "core.py" in md_str
    assert "PASS" in md_str
