"""Flask dashboard and scheduler entry point."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, abort, flash, redirect, render_template, request, url_for

from db import get_article, get_dashboard_stats, get_recent_runs, init_db, search_articles
from scraper import run_scrape
from sources import SOURCES

load_dotenv(Path(__file__).with_name(".env"))

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "local-development-only-change-me")
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

scheduler = None


@app.get("/")
def index():
    filters = {
        "q": request.args.get("q", "").strip(),
        "source": request.args.get("source", "").strip(),
        "cve": request.args.get("cve", "").strip(),
        "severity": request.args.get("severity", "").strip(),
        "date_from": request.args.get("date_from", "").strip(),
        "date_to": request.args.get("date_to", "").strip(),
    }
    allowed_sources = {item["name"] for item in SOURCES}
    if filters["source"] not in allowed_sources:
        filters["source"] = ""
    if filters["severity"] not in {"Critical", "High", "Medium", "Low", "None"}:
        filters["severity"] = ""
    articles = search_articles(filters)
    return render_template(
        "index.html",
        articles=articles,
        filters=filters,
        stats=get_dashboard_stats(),
        runs=get_recent_runs(),
        sources=SOURCES,
    )


@app.post("/scrape")
def scrape_now():
    result = run_scrape()
    flash(
        f"Scrape complete: {result['inserted']} new articles from {len(result['sources'])} feeds; "
        f"{result['errors']} feed errors.",
        "success" if result["errors"] == 0 else "warning",
    )
    return redirect(url_for("index"))


@app.get("/article/<int:article_id>")
def article_detail(article_id: int):
    article = get_article(article_id)
    if article is None:
        abort(404)
    return render_template("article.html", article=article)


@app.get("/health")
def health():
    return {"status": "ok", "database": "connected"}


def start_scheduler() -> None:
    global scheduler
    try:
        from apscheduler.schedulers.background import BackgroundScheduler
    except ImportError as exc:
        raise RuntimeError("APScheduler is missing. Install dependencies with: pip install -r requirements.txt") from exc
    if scheduler and scheduler.running:
        return
    interval = max(15, int(os.getenv("SCRAPE_INTERVAL_MINUTES", "240")))
    scheduler = BackgroundScheduler(daemon=True, timezone="UTC")
    scheduler.add_job(
        run_scrape,
        trigger="interval",
        minutes=interval,
        id="scheduled_feed_scrape",
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )
    scheduler.start()
    print(f"[SCHEDULER] Feed polling every {interval} minutes")


if __name__ == "__main__":
    init_db()
    if os.getenv("RUN_SCHEDULER", "true").lower() in {"1", "true", "yes"}:
        start_scheduler()
    host = os.getenv("FLASK_HOST", "127.0.0.1")
    port = int(os.getenv("FLASK_PORT", "5000"))
    app.run(host=host, port=port, debug=False, use_reloader=False)
