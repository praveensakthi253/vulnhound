"""Heuristic sweep: run every detector against every discovered parameter.

This is the no-LLM baseline. It needs no API key and gives the agent (and the
report) a deterministic floor of findings. The LLM agent builds on top of it.
"""
from typing import List

from .httpclient import HttpClient
from .recon import Endpoint
from .findings import FindingStore
from .detectors import PARAM_DETECTORS, detect_security_headers


def sweep(http: HttpClient, endpoints: List[Endpoint], store: FindingStore,
          log=lambda m: None) -> None:
    # Response-header hygiene, checked once on the root.
    for f in detect_security_headers(http, "/"):
        if store.add(f):
            log("  [+] {0}".format(f.title))

    for ep in endpoints:
        if ep.method != "GET" or not ep.params:
            continue
        for param in ep.params:
            for name, detector in PARAM_DETECTORS.items():
                try:
                    finding = detector(http, ep.path, param)
                except Exception:
                    continue
                if finding and store.add(finding):
                    log("  [+] {0}  ({1} via {2})".format(
                        finding.title, param, name))
