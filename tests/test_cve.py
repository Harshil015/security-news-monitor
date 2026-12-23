from cve import extract_cves, extract_cvss, severity_from_score


def test_extracts_unique_cves_case_insensitively():
    text = "Patch fixes cve-2025-12345 and CVE-2025-12345; also CVE-2024-9876."
    found = extract_cves(text)
    assert [item["cve_id"] for item in found] == ["CVE-2025-12345", "CVE-2024-9876"]


def test_extract_cvss():
    assert extract_cvss("The issue has a CVSS score of 9.8.") == (9.8, "Critical")
    assert extract_cvss("No score mentioned") == (None, None)
    assert extract_cvss("CVSS 10.0") == (10.0, "Critical")


def test_severity_bands():
    assert severity_from_score(7.5) == "High"
    assert severity_from_score(5.0) == "Medium"
    assert severity_from_score(2.0) == "Low"
