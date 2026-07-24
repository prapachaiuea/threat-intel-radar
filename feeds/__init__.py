from dataclasses import dataclass, field


@dataclass
class NormalizedIOC:
    """Common schema every feed parser normalizes into."""

    source: str
    ioc_type: str  # "url" | "ip" | "domain" | "hash" | "unknown"
    value: str
    threat_type: str
    malware: str | None
    first_seen: str
    tags: list = field(default_factory=list)
    confidence: int | None = None
    reference: str | None = None

    @property
    def dedupe_key(self) -> tuple:
        return (self.ioc_type, self.value.strip().lower())
