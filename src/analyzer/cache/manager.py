"""SQLite-backed thread-safe, SQLi-proof cache manager for analysis responses."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Generator, Optional

from src.analyzer.schemas import CacheStats

logger = logging.getLogger(__name__)


class CacheManager:
    """Thread-safe SQLite cache manager for code analysis responses.

    Enforces 100% parameterized queries, Write-Ahead Logging (WAL) for concurrency,
    SHA-256 content verification, and thread-synchronized telemetry counters.

    Args:
        db_path: Path to the SQLite database file.
    """

    def __init__(self, db_path: str = ".complexity_cache.db") -> None:
        self.db_path: Path = Path(db_path)
        self._lock = threading.Lock()
        self.stats: Dict[str, int] = {"hits": 0, "misses": 0, "sets": 0}
        self._init_db()

    @contextmanager
    def _get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Provide a thread-safe connection context with WAL mode and proper timeout."""
        conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=30.0,
            isolation_level=None,  # Autocommit mode
        )
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        """Create cache schema and apply migrations if necessary."""
        with self._lock:
            try:
                # Ensure parent directory exists safely
                self.db_path.parent.mkdir(parents=True, exist_ok=True)
                with self._get_connection() as conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS llm_cache (
                            code_hash TEXT PRIMARY KEY,
                            response_json TEXT NOT NULL,
                            language TEXT DEFAULT 'python',
                            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                        )
                    """)
                    # Check for schema migration (adding language column if absent)
                    cursor = conn.execute("PRAGMA table_info(llm_cache)")
                    columns = [row[1] for row in cursor.fetchall()]
                    if "language" not in columns:
                        conn.execute("ALTER TABLE llm_cache ADD COLUMN language TEXT DEFAULT 'python'")
                logger.debug("Cache database initialized at %s with WAL mode enabled", self.db_path)
            except sqlite3.Error as exc:
                logger.error("Failed to initialize cache database: %s", exc)
                raise

    @staticmethod
    def _compute_hash(code_str: str) -> str:
        """Return a deterministic SHA-256 hex digest for normalized *code_str*."""
        normalized = code_str.strip().encode("utf-8")
        return hashlib.sha256(normalized).hexdigest()

    def get(self, code_str: str) -> Optional[Dict[str, Any]]:
        """Retrieve a cached response dict, or ``None`` on cache miss.

        Uses strict parameterized querying with ? placeholder.

        Args:
            code_str: Source code string to query.

        Returns:
            Deserialized response dict if present, else None.
        """
        code_hash = self._compute_hash(code_str)
        try:
            with self._get_connection() as conn:
                cursor = conn.execute(
                    "SELECT response_json FROM llm_cache WHERE code_hash = ?",
                    (code_hash,),
                )
                row = cursor.fetchone()
                if row:
                    with self._lock:
                        self.stats["hits"] += 1
                    logger.debug("Cache HIT for digest %s…", code_hash[:12])
                    return json.loads(row[0])
        except (sqlite3.Error, json.JSONDecodeError) as exc:
            logger.warning("Cache retrieval error: %s", exc)

        with self._lock:
            self.stats["misses"] += 1
        logger.debug("Cache MISS for digest %s…", code_hash[:12])
        return None

    def set(self, code_str: str, response_data: Dict[str, Any], language: str = "python") -> None:
        """Store *response_data* under the SHA-256 hash of *code_str*.

        Args:
            code_str: Source code string.
            response_data: Dictionary payload to cache.
            language: Programming language identifier.
        """
        code_hash = self._compute_hash(code_str)
        response_json = json.dumps(response_data, separators=(",", ":"))
        try:
            with self._get_connection() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO llm_cache (code_hash, response_json, language, created_at)
                    VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                    """,
                    (code_hash, response_json, language),
                )
            with self._lock:
                self.stats["sets"] += 1
            logger.debug("Cache SET for digest %s… (%s)", code_hash[:12], language)
        except sqlite3.Error as exc:
            logger.warning("Cache write error: %s", exc)

    def clear(self) -> int:
        """Delete all cached entries. Returns the number of rows purged."""
        try:
            with self._get_connection() as conn:
                cursor = conn.execute("DELETE FROM llm_cache")
                count = cursor.rowcount
            with self._lock:
                self.stats["hits"] = 0
                self.stats["misses"] = 0
                self.stats["sets"] = 0
            logger.info("Purged %d cache entries from %s", count, self.db_path)
            return count
        except sqlite3.Error as exc:
            logger.warning("Cache clear error: %s", exc)
            return 0

    def size(self) -> int:
        """Return the total number of entries in the database."""
        try:
            with self._get_connection() as conn:
                cursor = conn.execute("SELECT COUNT(*) FROM llm_cache")
                row = cursor.fetchone()
                return int(row[0]) if row else 0
        except sqlite3.Error:
            return 0

    def get_telemetry(self) -> CacheStats:
        """Return structured telemetry metrics for cache hits, misses, and hit rate."""
        with self._lock:
            hits = self.stats.get("hits", 0)
            misses = self.stats.get("misses", 0)
            sets = self.stats.get("sets", 0)

        total_requests = hits + misses
        hit_rate = (hits / total_requests * 100.0) if total_requests > 0 else 0.0

        return CacheStats(
            hits=hits,
            misses=misses,
            sets=sets,
            total_requests=total_requests,
            hit_rate_pct=round(hit_rate, 1),
            database_entries=self.size(),
        )

    def reset_stats(self) -> None:
        """Reset in-memory hit/miss telemetry counters."""
        with self._lock:
            self.stats["hits"] = 0
            self.stats["misses"] = 0
            self.stats["sets"] = 0
