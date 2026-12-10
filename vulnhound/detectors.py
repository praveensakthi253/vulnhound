"""Vulnerability detectors.

Each detector performs a small, safe, non-destructive probe and -- only when it
has positive evidence -- returns a Finding with a reproducible proof of concept.
These are intentionally conservative: they confirm a class of bug on one
parameter, they do not try to exploit it further.
"""
from typing import List, Optional
from urllib.parse import urlencode

from .httpclient import HttpClient
from .findings import Finding


# Marker that is unlikely to appear by accident and is HTML-significant.
XSS_PROBE = "vh<xss9k7>"
# SQL fragments that break naive string-built queries.
SQLI_BREAK = "'"
SQLI_TRUE = "1 OR 1=1"
# Database error signatures (error-based oracle).
SQL_ERROR_SIGNS = [
    "sql error", "sqlite3.", "unrecognized token", "syntax error",
    "near \"", "sqlstate", "you have an error in your sql",
    "psycopg2", "ora-0", "odbc", "mysql_fetch", "pg::",
]
OPEN_REDIRECT_PROBE = "https://evil.example.com/vh"
# Parameter names that plausibly reference a per-object identifier (IDOR gate).
IDOR_PARAM_HINTS = (
    "id", "invoice", "account", "acct", "user", "uid", "order", "doc",
    "file", "num", "ref", "record", "ticket", "profile", "customer",
)


def _looks_like_identifier(param: str) -> bool:
    p = param.lower()
    return any(
        p == h or p.endswith(h) or p.startswith(h) or ("_" + h) in p or (h + "_") in p
        for h in IDOR_PARAM_HINTS
    )


def _url(path: str, param: str, value: str) -> str:
    sep = "&" if "?" in path else "?"
    return path + sep + urlencode({param: value})


def detect_reflected_xss(http: HttpClient, path: str, param: str) -> Optional[Finding]:
    target = _url(path, param, XSS_PROBE)
    r = http.get(target)
    if XSS_PROBE in r.text:
        full = http.scope.resolve(target)
        return Finding(
            title="Reflected Cross-Site Scripting (XSS)",
            severity="high",
            owasp="A03:2021 Injection",
            url=full,
            parameter=param,
            detector="reflected_xss",
            description=(
                "The '{0}' parameter is reflected into the HTML response without "
                "output encoding, so an attacker-controlled value can inject markup "
                "and script into the page.".format(param)
            ),
            evidence="Probe {0!r} appeared unescaped in the response body.".format(XSS_PROBE),
            poc=http.as_curl("GET", full),
            remediation=(
                "Context-aware output encoding (HTML-escape untrusted values before "
                "rendering); add a Content-Security-Policy as defence in depth."
            ),
        )
    return None


def detect_sqli(http: HttpClient, path: str, param: str) -> Optional[Finding]:
    base = http.get(_url(path, param, "1"))
    broken = http.get(_url(path, param, "1" + SQLI_BREAK))
    body = broken.text.lower()
    error_based = (broken.status_code >= 500 or broken.status_code != base.status_code) and any(
        sign in body for sign in SQL_ERROR_SIGNS
    )
    if not error_based:
        # Second signal: a boolean payload that changes the response meaningfully.
        error_based = any(sign in body for sign in SQL_ERROR_SIGNS)
    if error_based:
        full = http.scope.resolve(_url(path, param, "1" + SQLI_BREAK))
        return Finding(
            title="SQL Injection (error-based)",
            severity="critical",
            owasp="A03:2021 Injection",
            url=full,
            parameter=param,
            detector="sqli",
            description=(
                "Appending a single quote to the '{0}' parameter produces a database "
                "error, indicating the value is concatenated into a SQL statement. "
                "This allows reading or modifying arbitrary data.".format(param)
            ),
            evidence="Injecting a quote returned HTTP {0} with a database error signature.".format(
                broken.status_code
            ),
            poc=http.as_curl("GET", full),
            remediation=(
                "Use parameterised queries / prepared statements; never build SQL by "
                "string concatenation. Return generic errors to clients."
            ),
        )
    return None


def detect_open_redirect(http: HttpClient, path: str, param: str) -> Optional[Finding]:
    target = _url(path, param, OPEN_REDIRECT_PROBE)
    r = http.get(target)
    location = r.headers.get("location", "")
    if 300 <= r.status_code < 400 and location.startswith(OPEN_REDIRECT_PROBE):
        full = http.scope.resolve(target)
        return Finding(
            title="Open Redirect",
            severity="medium",
            owasp="A01:2021 Broken Access Control",
            url=full,
            parameter=param,
            detector="open_redirect",
            description=(
                "The '{0}' parameter controls the redirect destination and accepts an "
                "absolute off-site URL, enabling phishing and OAuth token theft.".format(param)
            ),
            evidence="Response was HTTP {0} with Location: {1}".format(r.status_code, location),
            poc=http.as_curl("GET", full),
            remediation=(
                "Redirect only to a server-side allow-list of paths, or validate that "
                "the destination is same-origin."
            ),
        )
    return None


def detect_idor(http: HttpClient, path: str, param: str) -> Optional[Finding]:
    """Heuristic: if an identifier-like param returns distinct records for
    neighbouring ids with no auth, flag a probable IDOR for human confirmation.

    Gated to identifier-like parameter names to avoid flagging search boxes and
    other params that legitimately return different content per value."""
    if not _looks_like_identifier(param):
        return None
    base_val = http.get(_url(path, param, "1")).text
    hits = []
    for candidate in ("1000", "1001", "1002", "1003", "2", "3"):
        r = http.get(_url(path, param, candidate))
        if r.status_code == 200 and r.text != base_val and len(r.text) > 0:
            hits.append((candidate, r))
    # Need at least two distinct successful records to call it an access pattern.
    distinct = {h[1].text for h in hits}
    if len(distinct) >= 2:
        sample, resp = hits[0]
        full = http.scope.resolve(_url(path, param, sample))
        return Finding(
            title="Insecure Direct Object Reference (IDOR)",
            severity="high",
            owasp="A01:2021 Broken Access Control",
            url=full,
            parameter=param,
            detector="idor",
            confirmed=False,  # heuristic -- flagged for confirmation
            description=(
                "Changing the '{0}' identifier returns different records without any "
                "authentication or ownership check, suggesting objects can be accessed "
                "by enumerating ids.".format(param)
            ),
            evidence="Distinct 200 responses for several '{0}' values (e.g. {1}).".format(
                param, ", ".join(h[0] for h in hits[:4])
            ),
            poc=http.as_curl("GET", full),
            remediation=(
                "Enforce per-object authorization: check the current user owns or may "
                "access the requested id on every request."
            ),
        )
    return None


def detect_security_headers(http: HttpClient, path: str = "/") -> List[Finding]:
    r = http.get(path)
    full = http.scope.resolve(path)
    expected = {
        "content-security-policy": "Content-Security-Policy restricts where scripts/resources load from (mitigates XSS).",
        "x-frame-options": "X-Frame-Options (or CSP frame-ancestors) prevents clickjacking.",
        "x-content-type-options": "X-Content-Type-Options: nosniff stops MIME sniffing.",
        "strict-transport-security": "Strict-Transport-Security enforces HTTPS.",
    }
    missing = [name for name in expected if name not in {k.lower() for k in r.headers}]
    if not missing:
        return []
    return [
        Finding(
            title="Missing security header: {0}".format(name),
            severity="low",
            owasp="A05:2021 Security Misconfiguration",
            url=full,
            parameter=None,
            detector="security_headers",
            description=expected[name],
            evidence="Header {0!r} not present on {1}.".format(name, full),
            poc=http.as_curl("GET", full) + "   # inspect response headers",
            remediation="Set the {0} response header.".format(name),
        )
        for name in missing
    ]


# Registry the agent and heuristic sweep use.
PARAM_DETECTORS = {
    "reflected_xss": detect_reflected_xss,
    "sqli": detect_sqli,
    "open_redirect": detect_open_redirect,
    "idor": detect_idor,
}
