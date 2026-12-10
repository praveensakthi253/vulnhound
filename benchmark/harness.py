"""Scoring harness.

Runs a vulnhound scan against a labeled target, matches each finding to the
suite's ground truth, and computes precision / recall / F1 per vulnerability
class and overall. Honest by design: an unmatched finding is a false positive
and a missed ground-truth item is a false negative -- both show up in the score.
"""
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from vulnhound.findings import Finding

# Canonical class for each built-in detector.
CLASS_BY_DETECTOR = {
    "reflected_xss": "xss",
    "sqli": "sqli",
    "open_redirect": "open_redirect",
    "idor": "idor",
    "security_headers": "security_headers",
}
# Fallback for agent-reported findings (detector == "agent"): match on title.
CLASS_BY_KEYWORD = [
    ("sql injection", "sqli"),
    ("cross-site scripting", "xss"),
    ("xss", "xss"),
    ("open redirect", "open_redirect"),
    ("insecure direct object", "idor"),
    ("idor", "idor"),
    ("security header", "security_headers"),
]


@dataclass
class FindingKey:
    cls: str
    path: str
    param: Optional[str]
    signature: Optional[str]  # for security_headers: the header name


def _norm_path(p: str) -> str:
    p = (p or "/").split("?")[0].split("#")[0]
    if len(p) > 1 and p.endswith("/"):
        p = p.rstrip("/")
    return p or "/"


def classify(f: Finding) -> FindingKey:
    cls = CLASS_BY_DETECTOR.get(f.detector)
    if cls is None:
        title = (f.title or "").lower()
        cls = next((c for kw, c in CLASS_BY_KEYWORD if kw in title), "unknown")
    signature = None
    if cls == "security_headers":
        # title form: "Missing security header: <name>"
        if ":" in f.title:
            signature = f.title.split(":", 1)[1].strip().lower()
    return FindingKey(cls=cls, path=_norm_path(urlparse(f.url).path),
                      param=f.parameter, signature=signature)


def _matches(expected: dict, key: FindingKey) -> bool:
    if expected["class"] != key.cls:
        return False
    if _norm_path(expected.get("path", "/")) != key.path:
        return False
    if "param" in expected and expected["param"] != key.param:
        return False
    if "signature" in expected:
        if (expected["signature"] or "").lower() != (key.signature or ""):
            return False
    return True


@dataclass
class ClassScore:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        d = self.tp + self.fp
        return self.tp / d if d else 1.0

    @property
    def recall(self) -> float:
        d = self.tp + self.fn
        return self.tp / d if d else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0


@dataclass
class ScoreResult:
    overall: ClassScore
    per_class: Dict[str, ClassScore]
    false_positives: List[FindingKey]
    false_negatives: List[dict]
    matched: List[Tuple[dict, FindingKey]]


def score(expected: List[dict], findings: List[Finding]) -> ScoreResult:
    keys = [classify(f) for f in findings]
    matched_idx = set()  # type: set
    per_class = {}        # type: Dict[str, ClassScore]
    matched_pairs = []    # type: List[Tuple[dict, FindingKey]]
    fns = []              # type: List[dict]

    def bucket(cls: str) -> ClassScore:
        return per_class.setdefault(cls, ClassScore())

    for exp in expected:
        hit = None
        for i, key in enumerate(keys):
            if i in matched_idx:
                continue
            if _matches(exp, key):
                hit = i
                break
        if hit is not None:
            matched_idx.add(hit)
            bucket(exp["class"]).tp += 1
            matched_pairs.append((exp, keys[hit]))
        else:
            bucket(exp["class"]).fn += 1
            fns.append(exp)

    fps = []  # type: List[FindingKey]
    for i, key in enumerate(keys):
        if i not in matched_idx:
            bucket(key.cls).fp += 1
            fps.append(key)

    overall = ClassScore(
        tp=sum(c.tp for c in per_class.values()),
        fp=sum(c.fp for c in per_class.values()),
        fn=sum(c.fn for c in per_class.values()),
    )
    return ScoreResult(overall=overall, per_class=per_class,
                       false_positives=fps, false_negatives=fns,
                       matched=matched_pairs)
