"""Feodo Tracker (abuse.ch) — active botnet C2 IP addresses. No auth required."""

import requests

from feeds import NormalizedIOC

FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
SOURCE = "Feodo Tracker"


def fetch_recent(timeout: int = 20) -> list:
    response = requests.get(FEED_URL, timeout=timeout)
    response.raise_for_status()
    return parse(response.json())


def parse(entries) -> list:
    results = []
    for entry in entries:
        malware = entry.get("malware")
        results.append(
            NormalizedIOC(
                source=SOURCE,
                ioc_type="ip",
                value=entry.get("ip_address", ""),
                threat_type="botnet_c2",
                malware=malware,
                first_seen=entry.get("first_seen", ""),
                tags=[malware] if malware else [],
                confidence=None,
                reference=None,
            )
        )
    return results
