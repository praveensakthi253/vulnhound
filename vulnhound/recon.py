"""Lightweight recon: crawl the target, pull out links, query params and forms.

Uses only the standard library HTML parser so there are no heavy deps.
"""
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple
from urllib.parse import urlparse, parse_qsl
from html.parser import HTMLParser

from .httpclient import HttpClient, ScopeError


@dataclass
class Endpoint:
    path: str                                  # path without query, e.g. /search
    params: List[str] = field(default_factory=list)   # query param names seen
    method: str = "GET"

    def key(self) -> str:
        return "{0} {1}".format(self.method, self.path)


class _LinkFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links = []   # type: List[str]
        self.forms = []   # type: List[Tuple[str, str, List[str]]]  (action, method, fields)
        self._cur_form = None  # type: ignore

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._cur_form = [a.get("action", ""), (a.get("method") or "GET").upper(), []]
        elif tag in ("input", "textarea", "select") and self._cur_form is not None:
            if a.get("name"):
                self._cur_form[2].append(a["name"])

    def handle_endtag(self, tag):
        if tag == "form" and self._cur_form is not None:
            self.forms.append(tuple(self._cur_form))  # type: ignore
            self._cur_form = None


class Recon:
    def __init__(self, http: HttpClient, max_pages: int = 25) -> None:
        self.http = http
        self.max_pages = max_pages

    def crawl(self) -> Tuple[List[Endpoint], Dict[str, str]]:
        """Return discovered endpoints and a fingerprint of the target."""
        seen_paths = set()      # type: Set[str]
        endpoints = {}          # type: Dict[str, Endpoint]
        fingerprint = {}        # type: Dict[str, str]
        queue = ["/"]

        while queue and len(seen_paths) < self.max_pages:
            path = queue.pop(0)
            if path in seen_paths:
                continue
            seen_paths.add(path)
            try:
                resp = self.http.get(path)
            except (ScopeError, Exception):
                continue

            if path == "/":
                fingerprint = {
                    "server": resp.headers.get("server", "?"),
                    "status": str(resp.status_code),
                    "powered_by": resp.headers.get("x-powered-by", ""),
                    "content_type": resp.headers.get("content-type", ""),
                }

            self._record(endpoints, path, "GET")

            ctype = resp.headers.get("content-type", "")
            if "html" not in ctype:
                continue

            parser = _LinkFormParser()
            try:
                parser.feed(resp.text)
            except Exception:
                pass

            for href in parser.links:
                self._enqueue(href, queue, seen_paths, endpoints)
            for action, method, fields in parser.forms:
                ep = self._record(endpoints, action or path, method)
                for f in fields:
                    if f not in ep.params:
                        ep.params.append(f)

        return list(endpoints.values()), fingerprint

    def _enqueue(self, href, queue, seen_paths, endpoints):
        parsed = urlparse(href)
        if parsed.scheme and parsed.scheme not in ("http", "https"):
            return
        if parsed.netloc and parsed.netloc != self.http.scope.host:
            return
        path = parsed.path or "/"
        ep = self._record(endpoints, path, "GET")
        for name, _ in parse_qsl(parsed.query):
            if name not in ep.params:
                ep.params.append(name)
        if path not in seen_paths and path not in queue:
            queue.append(path)

    @staticmethod
    def _record(endpoints, path, method):
        path = path.split("#")[0] or "/"
        if "?" in path:
            path = path.split("?")[0]
        key = "{0} {1}".format(method, path)
        if key not in endpoints:
            endpoints[key] = Endpoint(path=path, method=method)
        return endpoints[key]
