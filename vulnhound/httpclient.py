"""A thin HTTP client wrapper the agent and detectors share.

It is scoped to a single target base URL and refuses to send requests off-host,
so a run stays inside the system you were authorized to test.
"""
from typing import Optional, Dict, Tuple
from urllib.parse import urljoin, urlparse
import httpx


class ScopeError(Exception):
    """Raised when a request would leave the authorized target host."""


class Scope:
    def __init__(self, base_url: str) -> None:
        if "://" not in base_url:
            base_url = "http://" + base_url
        self.base_url = base_url.rstrip("/")
        self.host = urlparse(self.base_url).netloc

    def resolve(self, url_or_path: str) -> str:
        absolute = urljoin(self.base_url + "/", url_or_path)
        host = urlparse(absolute).netloc
        if host != self.host:
            raise ScopeError(
                "Refusing to request {0!r}: host {1!r} is outside the authorized "
                "target {2!r}.".format(absolute, host, self.host)
            )
        return absolute


class HttpClient:
    def __init__(self, scope: Scope, timeout: float = 10.0) -> None:
        self.scope = scope
        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=False,  # we want to SEE 3xx (open-redirect detection)
            headers={"User-Agent": "vulnhound/0.1 (authorized security testing)"},
        )
        self.request_count = 0

    def request(
        self,
        method: str,
        url_or_path: str,
        params: Optional[Dict[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[str] = None,
    ) -> httpx.Response:
        url = self.scope.resolve(url_or_path)
        self.request_count += 1
        return self._client.request(
            method.upper(), url, params=params, headers=headers, content=data
        )

    def get(self, url_or_path: str, params: Optional[Dict[str, str]] = None) -> httpx.Response:
        return self.request("GET", url_or_path, params=params)

    @staticmethod
    def as_curl(method: str, url: str, headers: Optional[Dict[str, str]] = None,
                data: Optional[str] = None) -> str:
        parts = ["curl -i"]
        if method.upper() != "GET":
            parts.append("-X " + method.upper())
        for k, v in (headers or {}).items():
            parts.append("-H {0!r}".format("{0}: {1}".format(k, v)))
        if data:
            parts.append("--data {0!r}".format(data))
        parts.append("{0!r}".format(url))
        return " ".join(parts)

    def close(self) -> None:
        self._client.close()
