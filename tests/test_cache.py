"""Unit tests for SQLite cache manager, hit/miss lifecycle, and telemetry."""

import concurrent.futures
from src.analyzer.cache.manager import CacheManager


def test_cache_miss_and_hit(tmp_path):
    """Verify standard cache miss followed by store and cache hit."""
    db_file = str(tmp_path / "test_cache.db")
    cache = CacheManager(db_path=db_file)

    code = "def add(a, b): return a + b"
    mock_llm_response = {
        "maintainability_score": 95,
        "suggestions": ["Code is concise and clean."],
    }

    # 1. Assert initial cache miss
    assert cache.get(code) is None

    # 2. Store response
    cache.set(code, mock_llm_response, language="python")

    # 3. Assert cache hit
    cached_data = cache.get(code)
    assert cached_data is not None
    assert cached_data["maintainability_score"] == 95
    assert cached_data["suggestions"][0] == "Code is concise and clean."


def test_cache_clear_and_size(tmp_path):
    """Verify size counting and purge clearing operations."""
    db_file = str(tmp_path / "test_clear.db")
    cache = CacheManager(db_path=db_file)

    assert cache.size() == 0

    cache.set("code_snippet_1", {"score": 80})
    cache.set("code_snippet_2", {"score": 90})

    assert cache.size() == 2

    purged = cache.clear()
    assert purged == 2
    assert cache.size() == 0


def test_cache_telemetry_and_reset(tmp_path):
    """Verify structured telemetry calculation and counter resets."""
    db_file = str(tmp_path / "test_telemetry.db")
    cache = CacheManager(db_path=db_file)

    # 1 miss
    assert cache.get("non_existent") is None

    # 1 set
    cache.set("hello", {"data": 123})

    # 1 hit
    assert cache.get("hello") is not None

    telemetry = cache.get_telemetry()
    assert telemetry.hits == 1
    assert telemetry.misses == 1
    assert telemetry.total_requests == 2
    assert telemetry.hit_rate_pct == 50.0

    cache.reset_stats()
    cleared_telemetry = cache.get_telemetry()
    assert cleared_telemetry.hits == 0
    assert cleared_telemetry.misses == 0
    assert cleared_telemetry.hit_rate_pct == 0.0


def test_cache_multithreaded_concurrency(tmp_path):
    """Verify thread-safety during concurrent read and write operations."""
    db_file = str(tmp_path / "concurrent_cache.db")
    cache = CacheManager(db_path=db_file)

    def worker(i: int):
        snippet = f"def worker_{i}(): return {i}"
        cache.set(snippet, {"worker_id": i})
        res = cache.get(snippet)
        assert res is not None
        assert res["worker_id"] == i

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        futures = [executor.submit(worker, i) for i in range(20)]
        for f in concurrent.futures.as_completed(futures):
            f.result()

    assert cache.size() == 20
