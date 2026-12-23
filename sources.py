"""Known cybersecurity publisher RSS/Atom feeds.

Prefer feeds over scraping full HTML pages. Review each publisher's current
terms and feed conditions before deploying this beyond personal/local use.
"""

SOURCES = [
    {
        "name": "Krebs on Security",
        "feed_url": "https://krebsonsecurity.com/feed/",
        "site_url": "https://krebsonsecurity.com/",
    },
    {
        "name": "The Hacker News",
        "feed_url": "https://feeds.feedburner.com/TheHackersNews",
        "site_url": "https://thehackernews.com/",
    },
    {
        "name": "BleepingComputer",
        "feed_url": "https://www.bleepingcomputer.com/feed/",
        "site_url": "https://www.bleepingcomputer.com/",
    },
    {
        "name": "SecurityWeek",
        "feed_url": "https://www.securityweek.com/feed/",
        "site_url": "https://www.securityweek.com/",
    },
]
