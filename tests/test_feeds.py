import json
from pathlib import Path

from feeds import feodotracker, threatfox, urlhaus

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_urlhaus_parses_fixture():
    csv_text = (FIXTURES / "urlhaus_sample.csv").read_text(encoding="utf-8")
    results = urlhaus.parse(csv_text)

    assert len(results) == 5
    first = results[0]
    assert first.source == "URLhaus"
    assert first.ioc_type == "url"
    assert first.value == "http://91.92.242.236/files-129312398/files/file_9b06b3302db9dc02.exe"
    assert first.threat_type == "malware_download"
    assert "dropped-by-amadey" in first.tags
    assert first.reference == "https://urlhaus.abuse.ch/url/3891260/"


def test_feodotracker_parses_fixture():
    entries = json.loads((FIXTURES / "feodotracker_sample.json").read_text(encoding="utf-8"))
    results = feodotracker.parse(entries)

    assert len(results) == 3
    first = results[0]
    assert first.source == "Feodo Tracker"
    assert first.ioc_type == "ip"
    assert first.value == "162.243.103.246"
    assert first.threat_type == "botnet_c2"
    assert first.malware == "Emotet"
    assert first.tags == ["Emotet"]


def test_threatfox_parses_fixture():
    payload = json.loads((FIXTURES / "threatfox_sample.json").read_text(encoding="utf-8"))
    results = threatfox.parse(payload)

    assert len(results) == 4
    by_value = {r.value: r for r in results}

    domain_entry = by_value["tommy-ee.top"]
    assert domain_entry.ioc_type == "domain"
    assert domain_entry.threat_type == "payload_delivery"
    assert domain_entry.malware == "KongTuke"
    assert domain_entry.confidence == 100
    assert domain_entry.tags == ["KongTuke"]

    ip_port_entry = by_value["168.144.135.136:8080"]
    assert ip_port_entry.ioc_type == "ip:port"
    assert ip_port_entry.threat_type == "botnet_cc"
    assert set(ip_port_entry.tags) == {"Aisuru", "c2"}


def test_threatfox_handles_missing_tags():
    payload = {"1": [{"ioc_value": "example.com", "ioc_type": "domain", "threat_type": "unknown", "tags": None}]}
    results = threatfox.parse(payload)
    assert results[0].tags == []
