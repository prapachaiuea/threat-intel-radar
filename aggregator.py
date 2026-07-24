from collections import Counter
from dataclasses import dataclass, field


@dataclass
class AggregatedFeed:
    iocs: list
    feed_status: dict = field(default_factory=dict)

    @property
    def total_count(self) -> int:
        return len(self.iocs)

    def counts_by_type(self) -> Counter:
        return Counter(ioc.ioc_type for ioc in self.iocs)

    def counts_by_threat_type(self) -> Counter:
        return Counter(ioc.threat_type for ioc in self.iocs)

    def top_malware(self, n: int = 10) -> list:
        counter = Counter(ioc.malware for ioc in self.iocs if ioc.malware)
        return counter.most_common(n)


def merge_and_dedupe(feed_results: dict) -> AggregatedFeed:
    """feed_results: {source_name: (iocs_or_None, error_str_or_None)}

    Each feed is independent — one failing doesn't stop the others from
    being aggregated. feed_status records which feeds actually succeeded
    so the report can say so honestly rather than silently going quiet.
    """
    seen = {}
    feed_status = {}

    for source, (iocs, error) in feed_results.items():
        if error is not None:
            feed_status[source] = {"ok": False, "count": 0, "error": error}
            continue

        feed_status[source] = {"ok": True, "count": len(iocs), "error": None}
        for ioc in iocs:
            key = ioc.dedupe_key
            if key not in seen:
                seen[key] = ioc

    return AggregatedFeed(iocs=list(seen.values()), feed_status=feed_status)
