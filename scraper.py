"""RSS/Atom ingestion pipeline."""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from time import struct_time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import feedparser
import requests
from bs4 import BeautifulSoup

from alerts import maybe_send_alert
from cve import extract_cves
from db import get_article_cves, record_scrape_run, save_article
from sources import SOURCES

USER_AGENT = "SecurityNewsMonitor/1.0 (+local educational project; RSS reader)"
TRACKING_PARAMS = {"fbclid", "gclid", "mc_cid", "mc_eid"}


def clean_html(value: str, max_chars: int = 3000) -> str:
    soup = BeautifulSoup(value or "", "html.parser")
    for element in soup(["script", "style"]):
        element.decompose()
    text = soup.get_text(" ", strip=True)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:max_chars]


def canonicalize_url(url: str) -> str:
    parts = urlsplit(url.strip())
    query = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if not key.lower().startswith("utm_") and key.lower() not in TRACKING_PARAMS
    ]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def parse_date(entry: Any) -> str | None:
    for key in ("published_parsed", "updated_parsed"):
        value = entry.get(key)
        if isinstance(value, struct_time):
            return datetime(*value[:6], tzinfo=timezone.utc).isoformat()
    for key in ("published", "updated"):
        raw = entry.get(key)
        if raw:
            try:
                parsed = parsedate_to_datetime(raw)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.astimezone(timezone.utc).isoformat()
            except (TypeError, ValueError, OverflowError):
                continue
    return None


def entry_summary(entry: Any) -> str:
    if entry.get("summary"):
        return clean_html(entry.get("summary", ""))
    content = entry.get("content") or []
    if content:
        return clean_html(content[0].get("value", ""))
    return ""


def parse_feed_entries(feed_bytes: bytes, source_name: str) -> list[dict[str, Any]]:
    parsed = feedparser.parse(feed_bytes)
    articles: list[dict[str, Any]] = []
    for entry in parsed.entries:
        title = clean_html(entry.get("title", "Untitled"), max_chars=500)
        raw_url = entry.get("link") or entry.get("id") or ""
        if not title or not raw_url.startswith(("https://", "http://")):
            continue
        url = canonicalize_url(raw_url)
        summary = entry_summary(entry)
        searchable_text = f"{title}. {summary}"
        articles.append(
            {
                "source": source_name,
                "title": title,
                "url": url,
                "published_at": parse_date(entry),
                "summary": summary,
                "cves": extract_cves(searchable_text),
                "fetched_at": datetime.now(timezone.utc).isoformat(),
            }
        )
    return articles


def run_scrape() -> dict[str, Any]:
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"})
    overall = {"sources": [], "fetched": 0, "inserted": 0, "errors": 0}
    new_articles: list[tuple[int, dict[str, Any]]] = []

    for source in SOURCES:
        started_at = datetime.now(timezone.utc).isoformat()
        fetched = inserted = 0
        error_text = None
        try:
            response = session.get(source["feed_url"], timeout=(5, 25))
            response.raise_for_status()
            articles = parse_feed_entries(response.content, source["name"])
            fetched = len(articles)
            for article in articles:
                article_id, is_new = save_article(article)
                if is_new:
                    inserted += 1
                    new_articles.append((article_id, article))
            print(f"[SCRAPER] {source['name']}: fetched={fetched}, inserted={inserted}")
        except (requests.RequestException, ValueError, TypeError) as exc:
            error_text = str(exc)[:1000]
            print(f"[SCRAPER] {source['name']} failed: {error_text}")
        finished_at = datetime.now(timezone.utc).isoformat()
        record_scrape_run(source["name"], started_at, finished_at, fetched, inserted, error_text)
        overall["sources"].append(
            {"source": source["name"], "fetched": fetched, "inserted": inserted, "error": error_text}
        )
        overall["fetched"] += fetched
        overall["inserted"] += inserted
        if error_text:
            overall["errors"] += 1

    # Optional authoritative CVE enrichment is kept separate from feed parsing.
    # It is rate-limited in nvd.py and never blocks basic collection when off.
    if os.getenv("NVD_ENRICHMENT", "false").lower() in {"1", "true", "yes"}:
        from nvd import enrich_pending_cves
        try:
            limit = max(1, min(10, int(os.getenv("NVD_ENRICH_LIMIT", "5"))))
            overall["nvd_enriched"] = enrich_pending_cves(limit=limit)
        except Exception as exc:  # keep RSS ingestion successful if enrichment fails
            overall["nvd_error"] = str(exc)[:500]
            print(f"[NVD] Enrichment cycle failed: {exc}")

    # Evaluate alerts after optional NVD lookups, so CVSS thresholds can use
    # enriched scores rather than only scores mentioned in an article excerpt.
    for article_id, article in new_articles:
        maybe_send_alert(article, get_article_cves(article_id))

    return overall
