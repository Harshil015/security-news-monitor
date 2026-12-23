from db import get_article, init_db, save_article, search_articles, update_cve_from_nvd


def test_article_insert_dedup_and_search(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "test.db"))
    init_db()
    article = {
        "source": "Unit Test Source",
        "title": "Critical test vulnerability in ExampleApp",
        "url": "https://example.com/story/1",
        "published_at": "2026-01-02T10:00:00+00:00",
        "summary": "Details CVE-2026-12345",
        "fetched_at": "2026-01-02T10:05:00+00:00",
        "cves": [{"cve_id": "CVE-2026-12345", "context": "CVE-2026-12345", "cvss_score": 9.8, "severity": "Critical"}],
    }
    article_id, inserted_first = save_article(article)
    _, inserted_second = save_article(article)
    assert inserted_first is True
    assert inserted_second is False
    assert len(search_articles({"q": "ExampleApp"})) == 1
    assert len(search_articles({"cve": "CVE-2026-12345"})) == 1
    assert len(search_articles({"severity": "Critical"})) == 1

    update_cve_from_nvd(
        "CVE-2026-12345",
        "Example vulnerability description",
        9.8,
        "Critical",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-12345",
        "found",
        "2026-01-02T10:10:00+00:00",
        affected_products=["example vendor exampleapp"],
    )
    detail = get_article(article_id)
    assert detail["cves"][0]["description"] == "Example vulnerability description"
    assert detail["cves"][0]["affected_products"] == ["example vendor exampleapp"]
