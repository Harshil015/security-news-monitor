"""Optional NVD CVE API 2.0 enrichment."""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from typing import Any

import requests

from cve import severity_from_score
from db import get_cves_needing_enrichment, update_cve_from_nvd

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _best_cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None]:
    # Prefer v4.0, then v3.1/v3.0, then v2.0 metrics.
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        values = metrics.get(key) or []
        if not values:
            continue
        data = values[0].get("cvssData", {})
        score = data.get("baseScore")
        if score is not None:
            score = float(score)
            return score, severity_from_score(score)
    return None, None


def extract_affected_products(cve_record: dict[str, Any]) -> list[str]:
    """Extract readable vendor/product candidates from NVD CPE criteria."""
    found: set[str] = set()

    def walk(nodes: list[dict[str, Any]]) -> None:
        for node in nodes or []:
            for match in node.get("cpeMatch", []) or []:
                parts = match.get("criteria", "").split(":")
                if len(parts) >= 6 and parts[:2] == ["cpe", "2.3"]:
                    vendor, product = parts[3], parts[4]
                    if vendor not in {"", "*", "-"} and product not in {"", "*", "-"}:
                        found.add(f"{vendor.replace('_', ' ')} {product.replace('_', ' ')}")
            walk(node.get("children", []) or [])

    for configuration in cve_record.get("configurations", []) or []:
        walk(configuration.get("nodes", []) or [])
    return sorted(found)


def enrich_pending_cves(limit: int = 10) -> int:
    """Enrich a small batch; requests are throttled to respect NVD guidance."""
    api_key = os.getenv("NVD_API_KEY", "").strip()
    delay = max(0.0, float(os.getenv("NVD_REQUEST_DELAY_SECONDS", "6")))
    session = requests.Session()
    headers = {"User-Agent": "SecurityNewsMonitor/1.0 (local learning project)"}
    if api_key:
        headers["apiKey"] = api_key

    enriched = 0
    pending_cves = get_cves_needing_enrichment(limit)
    for index, cve_id in enumerate(pending_cves):
        try:
            response = session.get(
                NVD_URL,
                params={"cveId": cve_id},
                headers=headers,
                timeout=(5, 20),
            )
            response.raise_for_status()
            payload = response.json()
            vulnerabilities = payload.get("vulnerabilities", [])
            description = ""
            score = None
            severity = None
            status = "not_found"
            affected_products: list[str] = []
            if vulnerabilities:
                cve = vulnerabilities[0].get("cve", {})
                descriptions = cve.get("descriptions", [])
                description = next(
                    (item.get("value", "") for item in descriptions if item.get("lang") == "en"),
                    "",
                )
                score, severity = _best_cvss(cve.get("metrics", {}))
                affected_products = extract_affected_products(cve)
                status = "found"
            update_cve_from_nvd(
                cve_id=cve_id,
                description=description,
                score=score,
                severity=severity,
                nvd_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                status=status,
                enriched_at=datetime.now(timezone.utc).isoformat(),
                affected_products=affected_products,
            )
            enriched += 1
        except (requests.RequestException, ValueError, KeyError) as exc:
            # Leave status untouched so a later scheduled run can retry.
            print(f"[NVD] Could not enrich {cve_id}: {exc}")
        if index < len(pending_cves) - 1 and delay:
            time.sleep(delay)
    return enriched
