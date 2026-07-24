"""Fetches all feeds, aggregates + dedupes, runs the layer-coverage gap
analysis, and renders the static dashboard to docs/. Meant to be run by
the scheduled refresh workflow (live feeds) — see tests/ for the
offline, fixture-based parser tests used by the fast push/PR pipeline.
"""

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from aggregator import merge_and_dedupe
from coverage import gap_analysis
from feeds import feodotracker, threatfox, urlhaus

ROOT = Path(__file__).resolve().parent
DASHBOARD_DIR = ROOT / "dashboard"
OUTPUT_DIR = ROOT / "docs"

FEEDS = {
    "URLhaus": urlhaus.fetch_recent,
    "Feodo Tracker": feodotracker.fetch_recent,
    "ThreatFox": threatfox.fetch_recent,
}


def fetch_all() -> dict:
    """Each feed is fetched independently; one failing doesn't take down the rest."""
    results = {}
    for source, fetch_fn in FEEDS.items():
        try:
            results[source] = (fetch_fn(), None)
        except Exception as exc:  # noqa: BLE001 - deliberately broad, this is a best-effort external fetch
            results[source] = (None, str(exc))
    return results


def build_report_data(aggregated, gap) -> dict:
    recent_iocs = sorted(aggregated.iocs, key=lambda ioc: ioc.first_seen, reverse=True)[:30]

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "feed_status": aggregated.feed_status,
        "total_count": aggregated.total_count,
        "counts_by_type": aggregated.counts_by_type().most_common(),
        "counts_by_threat_type": aggregated.counts_by_threat_type().most_common(8),
        "top_malware": aggregated.top_malware(10),
        "gap": gap,
        "recent_iocs": recent_iocs,
    }


def render(report_data: dict) -> None:
    OUTPUT_DIR.mkdir(exist_ok=True)

    env = Environment(loader=FileSystemLoader(DASHBOARD_DIR), autoescape=True)
    env.filters["commas"] = lambda n: f"{n:,}"
    template = env.get_template("template.html")
    (OUTPUT_DIR / "index.html").write_text(template.render(**report_data), encoding="utf-8")

    shutil.copy(DASHBOARD_DIR / "style.css", OUTPUT_DIR / "style.css")
    shutil.copy(DASHBOARD_DIR / "script.js", OUTPUT_DIR / "script.js")

    snapshot = dict(report_data)
    snapshot["recent_iocs"] = [ioc.__dict__ for ioc in report_data["recent_iocs"]]
    (OUTPUT_DIR / "snapshot.json").write_text(json.dumps(snapshot, indent=2), encoding="utf-8")


def main():
    feed_results = fetch_all()
    aggregated = merge_and_dedupe(feed_results)
    gap = gap_analysis(aggregated)
    report_data = build_report_data(aggregated, gap)
    render(report_data)

    ok_feeds = sum(1 for status in aggregated.feed_status.values() if status["ok"])
    print(f"{ok_feeds}/{len(FEEDS)} feeds fetched successfully, {aggregated.total_count} unique IOCs, dashboard written to {OUTPUT_DIR}")


if __name__ == "__main__":
    main()
