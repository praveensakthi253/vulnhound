"""The expert policy that labels agent trajectories.

Given discovered endpoints, it decides which detectors a competent tester would
run on each parameter -- the "correct" actions a fine-tuned model should learn.
It encodes transferable heuristics (by parameter name/role), not answers
memorised from a specific target, so it generalises to new apps.
"""
import random
from typing import Dict, List, Optional

# Parameter-name roles -> ordered detectors to try.
ID_HINTS = ("id", "invoice", "account", "acct", "user", "uid", "order", "doc",
            "file", "num", "ref", "record", "ticket", "profile", "customer")
TEXT_HINTS = ("q", "query", "search", "s", "name", "title", "msg", "message",
              "comment", "body", "desc", "keyword", "term", "text")
URL_HINTS = ("next", "url", "redirect", "return", "returnurl", "dest",
             "destination", "callback", "continue", "goto", "link", "to")

# The two injections worth trying on almost any reflected/stored parameter.
UNIVERSAL = ("sqli", "reflected_xss")


def _role_detectors(param: str) -> List[str]:
    p = param.lower()

    def hit(hints):
        return any(p == h or p.endswith(h) or p.startswith(h) or
                   ("_" + h) in p or (h + "_") in p for h in hints)

    detectors = []  # type: List[str]
    if hit(ID_HINTS):
        detectors += ["sqli", "idor"]
    if hit(URL_HINTS):
        detectors += ["open_redirect"]
    if hit(TEXT_HINTS):
        detectors += ["reflected_xss", "sqli"]
    # Always consider the universal injections.
    for d in UNIVERSAL:
        if d not in detectors:
            detectors.append(d)
    # De-dup, preserve order.
    seen = set()
    ordered = []
    for d in detectors:
        if d not in seen:
            seen.add(d)
            ordered.append(d)
    return ordered


def plan_actions(endpoints, rng: Optional[random.Random] = None,
                 augment: bool = False) -> List[Dict[str, str]]:
    """Return an ordered list of {detector, path, param} actions.

    With augment=True the endpoint/parameter order is shuffled and the trailing
    universal detectors are sometimes dropped, to produce varied-but-valid
    trajectories from the same target.
    """
    rng = rng or random.Random()
    eps = [e for e in endpoints if e.method == "GET" and e.params]
    if augment:
        rng.shuffle(eps)

    actions = []  # type: List[Dict[str, str]]
    for ep in eps:
        params = list(ep.params)
        if augment:
            rng.shuffle(params)
        for param in params:
            dets = _role_detectors(param)
            if augment and len(dets) > 1 and rng.random() < 0.35:
                # Occasionally skip a trailing universal probe for variety.
                dets = dets[:-1]
            for det in dets:
                actions.append({"detector": det, "path": ep.path, "param": param})
    return actions


# Short natural-language rationale templates -> teach reasoning, not just actions.
RATIONALE = {
    "sqli": "The '{param}' parameter may be used in a database query; testing for SQL injection.",
    "reflected_xss": "'{param}' looks like it could be reflected into the page; testing for XSS.",
    "open_redirect": "'{param}' controls a destination; testing for an open redirect.",
    "idor": "'{param}' is an object identifier; checking whether records can be accessed by enumeration.",
}


def rationale(detector: str, param: str) -> str:
    return RATIONALE.get(detector, "Testing '{param}' with {det}.").format(
        param=param, det=detector)
