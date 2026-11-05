"""Unit tests for the Universal Polyglot Complexity Engine."""

from src.analyzer.metrics.polyglot import (
    calculate_polyglot_cognitive,
    calculate_polyglot_cyclomatic,
    compute_polyglot_metrics,
    detect_language,
    extract_polyglot_functions,
    strip_comments_and_strings,
)


def test_language_detection_by_extension():
    """Verify file extension mapping across all major languages."""
    assert detect_language("", "main.py") == "python"
    assert detect_language("", "app.js") == "javascript"
    assert detect_language("", "server.ts") == "typescript"
    assert detect_language("", "Component.jsx") == "jsx"
    assert detect_language("", "Page.tsx") == "tsx"
    assert detect_language("", "Service.java") == "java"
    assert detect_language("", "algo.cpp") == "cpp"
    assert detect_language("", "kernel.c") == "c"
    assert detect_language("", "controller.cs") == "csharp"
    assert detect_language("", "worker.go") == "go"
    assert detect_language("", "lib.rs") == "rust"
    assert detect_language("", "index.php") == "php"
    assert detect_language("", "script.rb") == "ruby"
    assert detect_language("", "view.swift") == "swift"
    assert detect_language("", "model.kt") == "kotlin"
    assert detect_language("", "schema.sql") == "sql"
    assert detect_language("", "deploy.sh") == "shell"


def test_language_detection_by_heuristic():
    """Verify syntax heuristic auto-detection for raw snippets."""
    py_code = "def calculate(items):\n    return [x * 2 for x in items]\n"
    assert detect_language(py_code) == "python"

    js_code = "const handleClick = (e) => {\n    console.log('clicked', e);\n};\n"
    assert detect_language(js_code) == "javascript"

    java_code = "public class Application {\n    public static void main(String[] args) {\n        System.out.println(42);\n    }\n}\n"
    assert detect_language(java_code) == "java"

    cpp_code = "#include <iostream>\nint main() {\n    std::cout << 42 << std::endl;\n    return 0;\n}\n"
    assert detect_language(cpp_code) == "cpp"

    go_code = "package main\nimport \"fmt\"\nfunc main() {\n    fmt.Println(\"Hello\")\n}\n"
    assert detect_language(go_code) == "go"

    rust_code = "pub fn execute() {\n    let mut counter = 0;\n    println!(\"{}\", counter);\n}\n"
    assert detect_language(rust_code) == "rust"


def test_polyglot_cyclomatic_javascript():
    """Verify McCabe cyclomatic calculation for JavaScript logic."""
    # Base (1) + if (+1) + && (+1) + for (+1) = 4
    js_code = """
    function validateUser(user, options) {
        if (user.isActive && user.hasToken) {
            for (let i = 0; i < options.retries; i++) {
                performSync();
            }
        }
    }
    """
    cyclo = calculate_polyglot_cyclomatic(js_code, language="javascript")
    assert cyclo == 4


def test_polyglot_cognitive_javascript():
    """Verify nesting penalties in Cognitive Complexity calculation."""
    # if (+1, nesting 0) -> for (+2, nesting 1) -> if (+3, nesting 2) = 6
    js_code = """
    function processMatrix(matrix) {
        if (matrix.length > 0) {
            for (let r = 0; r < matrix.length; r++) {
                if (matrix[r] !== null) {
                    execute(matrix[r]);
                }
            }
        }
    }
    """
    cog = calculate_polyglot_cognitive(js_code, language="javascript")
    assert cog >= 5


def test_polyglot_cyclomatic_java_and_cpp():
    """Verify cyclomatic analysis for Java and C++ code."""
    java_code = """
    public int score(int x, int y) {
        if (x > 10 || y > 10) {
            while (x < y) {
                x++;
            }
            return x;
        }
        return 0;
    }
    """
    # Base (1) + if (+1) + || (+1) + while (+1) = 4
    assert calculate_polyglot_cyclomatic(java_code, language="java") == 4

    cpp_code = """
    int evaluate(int a) {
        switch (a) {
            case 1: return 10;
            case 2: return 20;
            default: return 0;
        }
    }
    """
    # Base (1) + case 1 (+1) + case 2 (+1) = 3
    assert calculate_polyglot_cyclomatic(cpp_code, language="cpp") == 3


def test_polyglot_comment_and_string_stripping():
    """Verify that keywords inside comments or strings do not alter complexity."""
    code_with_comments = """
    // if x > 0 && y > 0
    /* while (true) { for (int i = 0; i < 10; i++) {} } */
    const message = "if this then that while loop";
    function simple() {
        return 42;
    }
    """
    clean_code, total_lines, comment_lines = strip_comments_and_strings(code_with_comments, "javascript")
    assert comment_lines >= 2
    # Only simple() function body, no control flow => base complexity 1
    assert calculate_polyglot_cyclomatic(code_with_comments, language="javascript") == 1


def test_polyglot_function_extraction():
    """Verify function identification and metric generation across languages."""
    js_snippet = """
    function login(email, pwd) {
        if (!email) return false;
        return true;
    }

    const logout = () => {
        clearSession();
    };
    """
    funcs = extract_polyglot_functions(js_snippet, language="javascript")
    names = [f.name for f in funcs]
    assert "login" in names
    assert any("logout" in n for n in names)


def test_compute_polyglot_metrics_aggregate():
    """Verify full suite aggregate metric output."""
    go_snippet = """
    package main
    // Calculate computes total sum
    func Calculate(nums []int) int {
        total := 0
        for _, n := range nums {
            if n > 0 {
                total += n
            }
        }
        return total
    }
    """
    metrics = compute_polyglot_metrics(go_snippet, language="go")
    assert metrics["language"] == "go"
    assert metrics["cyclomatic_complexity"] >= 3
    assert metrics["total_lines"] >= 8
    assert metrics["comment_lines"] >= 1
    assert metrics["max_nesting_depth"] >= 2



def test_big_o_estimation():
    """Verify Big-O asymptotic complexity calculations."""
    from src.analyzer.metrics.polyglot import estimate_big_o

    flat_code = "def add(a, b): return a + b"
    assert estimate_big_o(flat_code, "python").time_complexity == "O(1)"

    single_loop = "def find(items):\n    for x in items:\n        if x == 42: return True\n    return False"
    assert estimate_big_o(single_loop, "python").time_complexity == "O(n)"

    double_loop = """
    function multiplyMatrix(m) {
        for (let i = 0; i < m.length; i++) {
            for (let j = 0; j < m[i].length; j++) {
                compute(m[i][j]);
            }
        }
    }
    """
    assert estimate_big_o(double_loop, "javascript").time_complexity == "O(n²)"


def test_io_bottleneck_detection():
    """Verify detection of N+1 database queries and HTTP calls inside loops."""
    from src.analyzer.metrics.polyglot import detect_io_bottlenecks

    n1_code = """
    for user_id in user_ids:
        user = db.query(f"SELECT * FROM users WHERE id = {user_id}")
        records.append(user)
    """
    bottlenecks = detect_io_bottlenecks(n1_code, "python")
    assert len(bottlenecks) >= 1
    assert any(b.bottleneck_type == "N+1 Database Query" for b in bottlenecks)

    http_loop = """
    for (const req of requests) {
        const res = await axios.post("https://api.internal/endpoint", req);
        results.push(res.data);
    }
    """
    http_bottlenecks = detect_io_bottlenecks(http_loop, "javascript")
    assert len(http_bottlenecks) >= 1
    assert any("HTTP" in b.bottleneck_type for b in http_bottlenecks)


def test_solid_smell_detection():
    """Verify identification of architectural smells and parameter counts."""
    from src.analyzer.metrics.polyglot import detect_architectural_smells

    smell_code = """
    def create_transaction(account_id, amount, currency, recipient, timestamp, auth_mode, is_priority):
        return True
    """
    smells = detect_architectural_smells(smell_code, "python")
    assert len(smells) >= 1
    assert any(s.smell_type == "Long Parameter List" for s in smells)


def test_autofix_score_boost():
    """Verify deterministic auto-fix generation and mathematical score delta improvement."""
    from src.analyzer.metrics.polyglot import generate_auto_fix

    messy_code = """
    def sync_data(user, token):
        api_key = "sk_live_981273918237918273"
        while retry_count < 3:
            try:
                if sync_mode == "full":
                    for batch in range(10):
                        if batch % 2 == 0:
                            records_synced.append(f"batch_{batch}")
                        else:
                            continue
                elif sync_mode == "delta":
                    records_synced.append("delta_batch")
                break
            except ConnectionError:
                retry_count += 1
                if retry_count >= 3:
                    return None
        return records_synced
    """
    original_score = 42.0
    original_cyclo = 8
    original_cog = 12

    autofix = generate_auto_fix(
        code=messy_code,
        language="python",
        original_cyclo=original_cyclo,
        original_cog=original_cog,
        original_score=original_score,
    )

    assert autofix.score_delta > 0
    assert autofix.projected_score > original_score
    assert "sk_live_981273918237918273" not in autofix.refactored_code
    assert "os.getenv" in autofix.refactored_code
    assert len(autofix.improvements) >= 1


def test_rule_suppression():
    """Verify that false-positive rules can be suppressed cleanly."""
    from src.analyzer.metrics.polyglot import (
        detect_architectural_smells,
        detect_io_bottlenecks,
    )

    code = """
    def process_many_args(a1, a2, a3, a4, a5, a6):
        for i in range(10):
            res = db.query("SELECT 1")
    """
    # Without suppression: flags both
    smells_unfiltered = detect_architectural_smells(code, "python")
    io_unfiltered = detect_io_bottlenecks(code, "python")
    assert len(smells_unfiltered) >= 1
    assert len(io_unfiltered) >= 1

    # With suppression: mutes matching rules
    suppressed = {"ignore_parameter_count", "ignore_io_in_loops"}
    smells_filtered = detect_architectural_smells(code, "python", suppressed_rules=suppressed)
    io_filtered = detect_io_bottlenecks(code, "python", suppressed_rules=suppressed)
    assert len(smells_filtered) == 0
    assert len(io_filtered) == 0
