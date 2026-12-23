"""CVE and CVSS extraction helpers.

CVE IDs found in publisher feeds are references, not proof that the feed's
claims are complete or that a vulnerability affects a particular deployment.
"""

from __future__ import annotations

import re
from typing import Any

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
CVSS_PATTERN = re.compile(
    r"\bCVSS(?:\s*v?[234](?:\.\d)?)?\s*(?:score)?\s*(?:of|is|:|=)?\s*(10(?:\.0)?|[0-9](?:\.\d)?)\b",
    re.IGNORECASE,
)


def severity_from_score(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "None"


def extract_cvss(text: str) -> tuple[float | None, str | None]:
    """Return the first clearly labelled CVSS score, if present."""
    match = CVSS_PATTERN.search(text or "")
    if not match:
        return None, None
    try:
        score = float(match.group(1))
    except ValueError:
        return None, None
    if not 0.0 <= score <= 10.0:
        return None, None
    return score, severity_from_score(score)


def extract_cves(text: str) -> list[dict[str, Any]]:
    """Find unique CVE IDs and a small surrounding context string."""
    source = text or ""
    found: dict[str, dict[str, Any]] = {}
    for match in CVE_PATTERN.finditer(source):
        cve_id = match.group(0).upper()
        if cve_id in found:
            continue
        start = max(0, match.start() - 100)
        end = min(len(source), match.end() + 180)
        context = re.sub(r"\s+", " ", source[start:end]).strip()
        score, severity = extract_cvss(context)
        found[cve_id] = {
            "cve_id": cve_id,
            "context": context,
            "cvss_score": score,
            "severity": severity,
        }
    return list(found.values())
