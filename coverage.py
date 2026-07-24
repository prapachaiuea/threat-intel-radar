"""Compares what's actively circulating in threat intel against the
telemetry layer detection-as-code's rules actually operate on.

This deliberately does NOT claim "IOC X would trigger rule Y" — these
feeds report network/file indicators, while detection-as-code's 6 rules
are Sysmon/Windows-event (host) telemetry. Those are different layers
entirely, so a precise per-IOC correlation would be a false claim. What
IS honest and useful: how much of today's tracked threat activity sits
in a layer this ruleset doesn't currently look at.
"""

from collections import Counter

NETWORK_IOC_TYPES = {"url", "domain", "ip", "ip:port"}
FILE_IOC_TYPES = {"md5_hash", "sha1_hash", "sha256_hash"}

# detection-as-code's 6 rules all read Sysmon process_creation/process_access
# or the Windows Security event log — entirely host telemetry.
DETECTION_AS_CODE_LAYERS = {"host"}


def layer_for(ioc_type: str) -> str:
    if ioc_type in NETWORK_IOC_TYPES:
        return "network"
    if ioc_type in FILE_IOC_TYPES:
        return "file"
    return "unknown"


def gap_analysis(aggregated) -> dict:
    layer_counts = Counter(layer_for(ioc.ioc_type) for ioc in aggregated.iocs)
    total = sum(layer_counts.values()) or 1

    network_pct = round(100 * layer_counts.get("network", 0) / total)
    file_pct = round(100 * layer_counts.get("file", 0) / total)
    host_pct = round(100 * layer_counts.get("host", 0) / total)

    note = (
        f"{network_pct}% of today's tracked indicators are network-layer "
        f"(IP/domain/URL), {file_pct}% are file-layer (hashes). "
        f"detection-as-code's 6 rules are 100% host-layer (Sysmon process/log "
        f"telemetry) — these sources are complementary, not overlapping: this "
        f"feed can't tell you a Sysmon rule would fire, and the rules can't "
        f"tell you a domain is bad. A natural next expansion for "
        f"detection-as-code would be network-layer rules (e.g. DNS/proxy "
        f"queries against known-bad C2 infrastructure) to close that gap."
    )

    return {
        "layer_counts": dict(layer_counts),
        "network_pct": network_pct,
        "file_pct": file_pct,
        "host_pct": host_pct,
        "note": note,
    }
