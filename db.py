"""SQLite persistence layer."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any


def database_path() -> Path:
    path = Path(os.getenv("DATABASE_PATH", "data/security_news.db"))
    if not path.is_absolute():
        path = Path(__file__).resolve().parent / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(database_path(), timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS articles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                title TEXT NOT NULL,
                url TEXT NOT NULL UNIQUE,
                published_at TEXT,
                summary TEXT NOT NULL DEFAULT '',
                fetched_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_articles_published
                ON articles(published_at DESC);
            CREATE INDEX IF NOT EXISTS idx_articles_source
                ON articles(source);

            CREATE TABLE IF NOT EXISTS cves (
                cve_id TEXT PRIMARY KEY,
                description TEXT NOT NULL DEFAULT '',
                cvss_score REAL,
                severity TEXT,
                nvd_url TEXT,
                nvd_status TEXT NOT NULL DEFAULT 'not_checked',
                last_enriched_at TEXT,
                affected_products_json TEXT NOT NULL DEFAULT '[]'
            );

            CREATE TABLE IF NOT EXISTS article_cves (
                article_id INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
                cve_id TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
                context TEXT NOT NULL DEFAULT '',
                PRIMARY KEY(article_id, cve_id)
            );
            CREATE INDEX IF NOT EXISTS idx_article_cves_cve
                ON article_cves(cve_id);

            CREATE TABLE IF NOT EXISTS scrape_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                fetched_count INTEGER NOT NULL DEFAULT 0,
                inserted_count INTEGER NOT NULL DEFAULT 0,
                error TEXT
            );
            """
        )
        cve_columns = {row[1] for row in conn.execute("PRAGMA table_info(cves)").fetchall()}
        if "affected_products_json" not in cve_columns:
            conn.execute("ALTER TABLE cves ADD COLUMN affected_products_json TEXT NOT NULL DEFAULT '[]'")


def save_article(article: dict[str, Any]) -> tuple[int, bool]:
    """Insert one article and its CVE references atomically.

    URLs are unique. The boolean result is True only for a newly inserted row.
    """
    with connect() as conn:
        cursor = conn.execute(
            """INSERT OR IGNORE INTO articles
               (source, title, url, published_at, summary, fetched_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                article["source"],
                article["title"],
                article["url"],
                article.get("published_at"),
                article.get("summary", ""),
                article["fetched_at"],
            ),
        )
        inserted = cursor.rowcount == 1
        row = conn.execute(
            "SELECT id FROM articles WHERE url = ?", (article["url"],)
        ).fetchone()
        article_id = int(row["id"])

        for item in article.get("cves", []):
            cve_id = item["cve_id"]
            conn.execute(
                """INSERT OR IGNORE INTO cves
                   (cve_id, description, cvss_score, severity)
                   VALUES (?, ?, ?, ?)""",
                (
                    cve_id,
                    item.get("context", ""),
                    item.get("cvss_score"),
                    item.get("severity"),
                ),
            )
            # Keep a score discovered in an article only when no verified NVD
            # enrichment has already been stored.
            if item.get("cvss_score") is not None:
                conn.execute(
                    """UPDATE cves SET cvss_score = COALESCE(cvss_score, ?),
                       severity = COALESCE(severity, ?)
                       WHERE cve_id = ? AND nvd_status != 'found'""",
                    (item["cvss_score"], item.get("severity"), cve_id),
                )
            conn.execute(
                """INSERT OR IGNORE INTO article_cves
                   (article_id, cve_id, context) VALUES (?, ?, ?)""",
                (article_id, cve_id, item.get("context", "")),
            )
    return article_id, inserted


def record_scrape_run(
    source: str,
    started_at: str,
    finished_at: str,
    fetched_count: int,
    inserted_count: int,
    error: str | None = None,
) -> None:
    with connect() as conn:
        conn.execute(
            """INSERT INTO scrape_runs
               (source, started_at, finished_at, fetched_count, inserted_count, error)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (source, started_at, finished_at, fetched_count, inserted_count, error),
        )


def get_dashboard_stats() -> dict[str, Any]:
    with connect() as conn:
        total_articles = conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
        total_cves = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        high_or_critical = conn.execute(
            "SELECT COUNT(*) FROM cves WHERE cvss_score >= 7.0"
        ).fetchone()[0]
        last_run = conn.execute(
            "SELECT MAX(finished_at) FROM scrape_runs"
        ).fetchone()[0]
    return {
        "total_articles": total_articles,
        "total_cves": total_cves,
        "high_or_critical": high_or_critical,
        "last_run": last_run,
    }


def get_recent_runs(limit: int = 8) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM scrape_runs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


def search_articles(filters: dict[str, str], limit: int = 100) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []

    if filters.get("q"):
        term = f"%{filters['q'].strip()}%"
        clauses.append("(a.title LIKE ? OR a.summary LIKE ?)")
        params.extend([term, term])
    if filters.get("source"):
        clauses.append("a.source = ?")
        params.append(filters["source"])
    if filters.get("cve"):
        clauses.append(
            "EXISTS (SELECT 1 FROM article_cves ac WHERE ac.article_id = a.id AND ac.cve_id LIKE ?)"
        )
        params.append(f"%{filters['cve'].strip().upper()}%")
    if filters.get("severity"):
        clauses.append(
            "EXISTS (SELECT 1 FROM article_cves ac JOIN cves c ON c.cve_id = ac.cve_id "
            "WHERE ac.article_id = a.id AND lower(c.severity) = lower(?))"
        )
        params.append(filters["severity"])
    if filters.get("date_from"):
        clauses.append("substr(a.published_at, 1, 10) >= ?")
        params.append(filters["date_from"])
    if filters.get("date_to"):
        clauses.append("substr(a.published_at, 1, 10) <= ?")
        params.append(filters["date_to"])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT a.*,
               (SELECT GROUP_CONCAT(ac.cve_id, ', ')
                  FROM article_cves ac WHERE ac.article_id = a.id) AS cve_list,
               (SELECT MAX(c.cvss_score)
                  FROM article_cves ac JOIN cves c ON c.cve_id = ac.cve_id
                 WHERE ac.article_id = a.id) AS max_cvss,
               (SELECT GROUP_CONCAT(severity, ', ') FROM (
                    SELECT DISTINCT c.severity AS severity
                      FROM article_cves ac JOIN cves c ON c.cve_id = ac.cve_id
                     WHERE ac.article_id = a.id AND c.severity IS NOT NULL
                 )) AS severities
          FROM articles a
          {where_sql}
         ORDER BY COALESCE(a.published_at, a.fetched_at) DESC
         LIMIT ?
    """
    params.append(limit)
    with connect() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


def get_article_cves(article_id: int) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            """SELECT c.cve_id, c.cvss_score, c.severity
                 FROM article_cves ac JOIN cves c ON c.cve_id = ac.cve_id
                WHERE ac.article_id = ? ORDER BY c.cve_id""",
            (article_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_article(article_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT * FROM articles WHERE id = ?", (article_id,)).fetchone()
        if row is None:
            return None
        article = dict(row)
        cves = conn.execute(
            """SELECT c.cve_id, c.description, c.cvss_score, c.severity,
                      c.nvd_url, c.nvd_status, c.affected_products_json, ac.context
                 FROM article_cves ac JOIN cves c ON c.cve_id = ac.cve_id
                WHERE ac.article_id = ? ORDER BY c.cve_id""",
            (article_id,),
        ).fetchall()
    article["cves"] = [dict(item) for item in cves]
    for item in article["cves"]:
        try:
            item["affected_products"] = json.loads(item.get("affected_products_json") or "[]")
        except (TypeError, ValueError):
            item["affected_products"] = []
    return article


def get_cves_needing_enrichment(limit: int = 10) -> list[str]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT cve_id FROM cves WHERE nvd_status = 'not_checked' LIMIT ?",
            (limit,),
        ).fetchall()
    return [row["cve_id"] for row in rows]


def update_cve_from_nvd(
    cve_id: str,
    description: str | None,
    score: float | None,
    severity: str | None,
    nvd_url: str,
    status: str,
    enriched_at: str,
    affected_products: list[str] | None = None,
) -> None:
    with connect() as conn:
        conn.execute(
            """UPDATE cves SET description = COALESCE(NULLIF(?, ''), description),
               cvss_score = COALESCE(?, cvss_score),
               severity = COALESCE(?, severity), nvd_url = ?,
               nvd_status = ?, last_enriched_at = ?, affected_products_json = ?
               WHERE cve_id = ?""",
            (
                description or "", score, severity, nvd_url, status,
                enriched_at, json.dumps(affected_products or []), cve_id,
            ),
        )
