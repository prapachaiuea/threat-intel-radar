from aggregator import merge_and_dedupe
from coverage import gap_analysis
from feeds import NormalizedIOC


def _ioc(**overrides):
    defaults = dict(
        source="Test",
        ioc_type="url",
        value="http://example.com/a",
        threat_type="malware_download",
        malware=None,
        first_seen="2026-07-24 00:00:00",
        tags=[],
        confidence=None,
        reference=None,
    )
    defaults.update(overrides)
    return NormalizedIOC(**defaults)


def test_merge_dedupes_same_ioc_across_feeds():
    shared = _ioc(value="http://bad.example/x")
    feed_results = {
        "FeedA": ([shared], None),
        "FeedB": ([_ioc(value="http://bad.example/x"), _ioc(value="http://other.example/y")], None),
    }
    aggregated = merge_and_dedupe(feed_results)
    assert aggregated.total_count == 2


def test_merge_records_failed_feed_without_dropping_others():
    feed_results = {
        "FeedA": ([_ioc()], None),
        "FeedB": (None, "timeout"),
    }
    aggregated = merge_and_dedupe(feed_results)

    assert aggregated.total_count == 1
    assert aggregated.feed_status["FeedA"]["ok"] is True
    assert aggregated.feed_status["FeedB"] == {"ok": False, "count": 0, "error": "timeout"}


def test_gap_analysis_all_network_iocs():
    feed_results = {
        "FeedA": ([_ioc(ioc_type="url"), _ioc(ioc_type="ip", value="1.2.3.4")], None),
    }
    aggregated = merge_and_dedupe(feed_results)
    result = gap_analysis(aggregated)

    assert result["network_pct"] == 100
    assert result["file_pct"] == 0
    assert "host-layer" in result["note"]


def test_gap_analysis_mixed_network_and_file():
    feed_results = {
        "FeedA": (
            [
                _ioc(ioc_type="url", value="http://a"),
                _ioc(ioc_type="sha256_hash", value="deadbeef" * 8),
            ],
            None,
        ),
    }
    aggregated = merge_and_dedupe(feed_results)
    result = gap_analysis(aggregated)

    assert result["network_pct"] == 50
    assert result["file_pct"] == 50
