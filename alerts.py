"""Optional generic webhook alerting."""

from __future__ import annotations

import os

import requests


def maybe_send_alert(article: dict, cves: list[dict]) -> bool:
    webhook_url = os.getenv("ALERT_WEBHOOK_URL", "").strip()
    if not webhook_url:
        return False

    text = f"{article.get('title', '')} {article.get('summary', '')}".lower()
    keywords = [
        item.strip().lower()
        for item in os.getenv("ALERT_KEYWORDS", "").split(",")
        if item.strip()
    ]
    minimum = float(os.getenv("ALERT_MIN_CVSS", "7.0"))
    keyword_match = any(keyword in text for keyword in keywords) if keywords else False
    cvss_match = any(
        item.get("cvss_score") is not None and item["cvss_score"] >= minimum
        for item in cves
    )
    # Avoid noisy alerts: when no keywords are configured, require CVSS match;
    # when keywords are configured, either criterion is enough.
    should_alert = cvss_match or (bool(keywords) and keyword_match)
    if not should_alert:
        return False

    message = f"Security news alert: {article.get('title', '')} — {article.get('url', '')}"
    payload = {
        "event": "new_security_news_article",
        "text": message,      # Slack-style incoming webhook field
        "content": message,   # Discord-style incoming webhook field
        "title": article.get("title"),
        "url": article.get("url"),
        "source": article.get("source"),
        "published_at": article.get("published_at"),
        "cves": [
            {
                "cve_id": item.get("cve_id"),
                "cvss_score": item.get("cvss_score"),
                "severity": item.get("severity"),
            }
            for item in cves
        ],
    }
    try:
        response = requests.post(webhook_url, json=payload, timeout=(5, 15))
        response.raise_for_status()
        return True
    except requests.RequestException as exc:
        print(f"[ALERT] Webhook delivery failed: {exc}")
        return False
