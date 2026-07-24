"""ThreatFox (abuse.ch) — recent IOCs with structured threat-type tagging. No auth required."""

import requests

from feeds import NormalizedIOC

FEED_URL = "https://threatfox.abuse.ch/export/json/recent/"
SOURCE = "ThreatFox"


def fetch_recent(timeout: int = 20) -> list:
    response = requests.get(FEED_URL, timeout=timeout)
    response.raise_for_status()
    return parse(response.json())


def parse(payload: dict) -> list:
    results = []
    for entries in payload.values():
        for entry in entries:
            results.append(
                NormalizedIOC(
                    source=SOURCE,
                    ioc_type=entry.get("ioc_type", "unknown"),
                    value=entry.get("ioc_value", ""),
                    threat_type=entry.get("threat_type", "unknown"),
                    malware=entry.get("malware_printable") or entry.get("malware"),
                    first_seen=entry.get("first_seen_utc", ""),
                    tags=_parse_tags(entry.get("tags")),
                    confidence=entry.get("confidence_level"),
                    reference=entry.get("reference"),
                )
            )
    return results


def _parse_tags(raw) -> list:
    if not raw:
        return []
    if isinstance(raw, list):
        return raw
    return [t.strip() for t in str(raw).split(",") if t.strip()]
