# Security News Monitor

A local-first cybersecurity news monitor built with Python, Flask, RSS/Atom, and SQLite. It collects article metadata and feed excerpts, extracts CVE identifiers, optionally enriches CVEs from the National Vulnerability Database (NVD), and provides a searchable dashboard.

> **Data-quality note:** A CVE identifier mentioned in a news article is only a detected reference. It is not proof that the CVE is valid, exploitable, present in your environment, or associated with the software you use. Confirm affected products, versions, status, and remediation in vendor advisories and authoritative vulnerability databases.

## What is included

- RSS/Atom ingestion for Krebs on Security, The Hacker News, BleepingComputer, and SecurityWeek.
- BeautifulSoup-based cleanup of HTML embedded in feed descriptions; no full article body scraping by default.
- CVE identifier extraction and article-context capture.
- SQLite persistence with URL uniqueness and transactional article/CVE association.
- Flask dashboard with keyword, source, date, CVE, and severity filters.
- APScheduler polling (default every 4 hours) plus a manual refresh button.
- Optional NVD CVE API 2.0 enrichment for descriptions, CVSS scores, and CPE-based affected-product candidates.
- Optional generic JSON webhook alerts.
- Unit tests for extraction, filtering, and duplicate handling.

## Requirements

- Python 3.10 or newer
- Internet access to the configured RSS feeds
- Optional: NVD API key for more generous API rate limits
- Optional: an HTTPS webhook endpoint for alerts

## Setup

### 1. Create and activate a virtual environment

**Windows PowerShell**

```powershell
cd security-news-monitor
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

**Linux / Kali / macOS**

```bash
cd security-news-monitor
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Configure environment

Copy `.env.example` to `.env` and edit the values. At minimum, change `FLASK_SECRET_KEY` to a long random value.

```bash
# Linux / macOS
cp .env.example .env
```

```powershell
# Windows PowerShell
Copy-Item .env.example .env
```

The defaults bind Flask to `127.0.0.1` so the dashboard is only reachable from your own machine.

### 3. Start the app

```bash
python app.py
```

Open <http://127.0.0.1:5000>. Press **Refresh feeds** for the first collection. The scheduler runs every 240 minutes by default while this process remains running.

To run without the in-process scheduler, set `RUN_SCHEDULER=false` in `.env`; you can then call the manual refresh button or schedule a separate process.

## Optional NVD enrichment

NVD provides the CVE API 2.0 at <https://services.nvd.nist.gov/rest/json/cves/2.0>. Create an API key at <https://nvd.nist.gov/developers/request-an-api-key>, then set:

```dotenv
NVD_ENRICHMENT=true
NVD_API_KEY=your_personal_key
NVD_REQUEST_DELAY_SECONDS=6
NVD_ENRICH_LIMIT=5
```

The code in `nvd.py` implements the API client and rate-limited lookup. When `NVD_ENRICHMENT=true`, each feed cycle enriches up to five pending CVE references by default. Change `NVD_ENRICH_LIMIT` to a value from 1 to 10. The default six-second spacing is intentionally conservative; follow NVD's current guidance and limits. Keep enrichment disabled for a simple feed-only demo.
## Optional webhook alerts

Set a generic webhook URL and one or both alert conditions. The payload includes both `text` and `content` fields for common chat-webhook formats, as well as structured CVE metadata:

```dotenv
ALERT_WEBHOOK_URL=https://your-webhook-endpoint.example/ingest
ALERT_MIN_CVSS=7.0
ALERT_KEYWORDS=zero-day,ransomware,actively exploited
```

An article is sent when it contains a detected CVSS score at or above the threshold, or matches one of the configured keywords. If no keywords are configured, only the CVSS condition is used. Configure the receiver to accept JSON. Do not put secrets in source control.

## Project structure

```text
security-news-monitor/
├── app.py                 # Flask routes and APScheduler startup
├── alerts.py              # Optional webhook notifications
├── cve.py                 # CVE/CVSS extraction helpers
├── db.py                  # SQLite schema and data access
├── nvd.py                 # Optional NVD API client
├── scraper.py              # RSS/Atom download and parsing
├── sources.py              # Feed allowlist
├── templates/
│   ├── index.html
│   └── article.html
├── static/style.css
├── tests/
├── data/                   # Created/used for local SQLite database
├── .env.example
└── requirements.txt
```

## Tests

```bash
pytest -q
```

## Add or disable sources

Edit `SOURCES` in `sources.py`. Keep this as a trusted allowlist; do not accept arbitrary feed URLs from dashboard users. For each publisher:

1. Prefer its official RSS/Atom feed or a documented API.
2. Read the publisher's current terms, acceptable-use policy, and `robots.txt` before adding HTML crawling.
3. Check feed update frequency and whether excerpts are included.
4. Keep request rates low, use a descriptive User-Agent, set timeouts, and record failures.
5. Store only the minimum content needed; link to the original publisher rather than republishing full articles.

The feed URLs currently configured are:

| Publisher | Feed |
|---|---|
| Krebs on Security | <https://krebsonsecurity.com/feed/> |
| The Hacker News | <https://feeds.feedburner.com/TheHackersNews> |
| BleepingComputer | <https://www.bleepingcomputer.com/feed/> |
| SecurityWeek | <https://www.securityweek.com/feed/> |

A publicly reachable feed is not, by itself, a blanket licence to republish its contents. Review applicable terms and local law before redistribution or commercial use. This project stores short feed excerpts for personal monitoring and links to original publishers.

## Scheduling

The included APScheduler process runs while `python app.py` is running. For production-like or always-on use, run the worker under an appropriate process manager and ensure only one scheduler instance is active. Alternatively, disable the built-in scheduler and run the app's scrape logic through cron or Windows Task Scheduler. Avoid launching multiple concurrent scraper instances.

Example cron (from the project directory; virtual environment path may need adjustment):

```cron
0 */4 * * * cd /path/to/security-news-monitor && /path/to/security-news-monitor/.venv/bin/python -c "from db import init_db; from scraper import run_scrape; init_db(); run_scrape()"
```

## Ethics, legal, and operational limitations

- RSS/API-first is preferred; the app does not crawl publisher article pages.
- RSS availability does not establish permission to republish. Check current publisher terms and feed conditions before deploying.
- Do not bypass paywalls, bot protections, authentication, rate limits, or access controls.
- If you later add HTML fetching, review `robots.txt` and terms for each domain, obey disallow rules and rate limits, and avoid collecting personal data unnecessarily. A robots.txt file is a crawler preference signal, not a substitute for legal review or contractual terms.
- The app stores RSS title, URL, publication date, and a short excerpt. It does not claim to store full article text.
- CVE extraction is regex-based and can miss references or capture incidental mentions. CVSS may be absent or may refer to a different product/version context. NVD CPE matches are product candidates; validate versions and applicability before action.
- NVD records can lag initial reporting. Vendor advisories and CISA Known Exploited Vulnerabilities can provide additional operational context.
- The dashboard is not a SIEM, vulnerability scanner, or substitute for asset inventory and patch management.
- Keep the app bound to localhost unless you add authentication, CSRF protection, HTTPS, secret management, and deployment hardening. Do not expose this starter dashboard publicly as-is.
- Validate webhook destinations and protect webhook secrets in a real deployment.

## Suggested threat-intelligence workflow

1. Collect article metadata and excerpts.
2. Extract CVE references and retain the source article URL/context.
3. Enrich references from NVD or vendor advisories; record unknown values as unknown rather than assuming severity.
4. Compare affected products and versions against an authorized asset inventory.
5. Prioritize only when there is evidence of exposure, exploitation, or business impact.
6. Create a ticket or notify the responsible team, then track remediation and validation.

## Next improvements

- Add a separate CISA KEV feed/JSON ingestion path and flag known-exploited CVEs.
- Add product/vendor matching with an explicit reviewed software inventory.
- Add pagination, export, user authentication, CSRF protection, and per-user alert rules.
- Add source health/latency metrics and feed-level ETag/Last-Modified support.
- Add integration tests using saved feed fixtures and a staging webhook.
