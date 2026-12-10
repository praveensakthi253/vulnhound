"""Finding data model and an in-memory store."""
from dataclasses import dataclass, field, asdict
from typing import List, Optional
import datetime

# Severity -> rough CVSS-style score, for sorting and reporting.
SEVERITY_SCORE = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 3.0,
    "info": 0.0,
}


@dataclass
class Finding:
    title: str
    severity: str                      # critical | high | medium | low | info
    owasp: str                         # e.g. "A03:2021 Injection"
    url: str
    description: str
    evidence: str                      # what proved it (reflected payload, DB error, ...)
    poc: str                           # a copy-pasteable curl / request that reproduces it
    remediation: str = ""
    parameter: Optional[str] = None
    detector: str = ""                 # which detector/agent confirmed it
    confirmed: bool = True
    timestamp: str = field(
        default_factory=lambda: datetime.datetime.now().isoformat(timespec="seconds")
    )

    @property
    def score(self) -> float:
        return SEVERITY_SCORE.get(self.severity.lower(), 0.0)

    def key(self) -> str:
        # Dedup key: same class + same url + same param is the same finding.
        return "{0}|{1}|{2}".format(self.title, self.url, self.parameter or "")

    def to_dict(self) -> dict:
        d = asdict(self)
        d["score"] = self.score
        return d


class FindingStore:
    def __init__(self) -> None:
        self._by_key = {}  # type: dict

    def add(self, finding: Finding) -> bool:
        """Add a finding; returns False if it was a duplicate."""
        k = finding.key()
        if k in self._by_key:
            return False
        self._by_key[k] = finding
        return True

    @property
    def findings(self) -> List[Finding]:
        return sorted(
            self._by_key.values(),
            key=lambda f: (-f.score, f.title),
        )

    def __len__(self) -> int:
        return len(self._by_key)

    def counts_by_severity(self) -> dict:
        out = {k: 0 for k in SEVERITY_SCORE}
        for f in self._by_key.values():
            out[f.severity.lower()] = out.get(f.severity.lower(), 0) + 1
        return out
