"""URLhaus (abuse.ch) — recently reported malicious URLs. No auth required."""

import csv

import requests

from feeds import NormalizedIOC

FEED_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
SOURCE = "URLhaus"


def fetch_recent(timeout: int = 20) -> list:
    response = requests.get(FEED_URL, timeout=timeout)
    response.raise_for_status()
    return parse(response.text)


def parse(csv_text: str) -> list:
    lines = [line for line in csv_text.splitlines() if line and not line.startswith("#")]
    results = []
    for row in csv.reader(lines):
        if len(row) < 9:
            continue
        _id, dateadded, url, _url_status, _last_online, threat, tags, urlhaus_link, _reporter = row[:9]
        results.append(
            NormalizedIOC(
                source=SOURCE,
                ioc_type="url",
                value=url,
                threat_type=threat or "unknown",
                malware=None,
                first_seen=dateadded,
                tags=[t for t in tags.split(",") if t],
                confidence=None,
                reference=urlhaus_link,
            )
        )
    return results
