"""Tools the LLM agent can call, plus a dispatcher that executes them.

The tool schemas are Anthropic tool-use definitions. The dispatcher binds them
to the live HTTP client, recon results and finding store for a run.
"""
import json
from typing import Any, Dict, List

from .httpclient import HttpClient, ScopeError
from .recon import Endpoint
from .findings import Finding, FindingStore, SEVERITY_SCORE
from .detectors import PARAM_DETECTORS, detect_security_headers

MAX_BODY = 2500  # chars of response body returned to the model

TOOL_SCHEMAS = [
    {
        "name": "http_request",
        "description": (
            "Send one HTTP request to the target and get the status, selected "
            "response headers and a truncated body. Use this to probe behaviour. "
            "Requests outside the authorized target host are refused."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "default": "GET"},
                "path": {
                    "type": "string",
                    "description": "Path or relative URL, e.g. /search?q=test",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "run_detector",
        "description": (
            "Run a built-in vulnerability detector against one parameter. Detectors: "
            + ", ".join(sorted(PARAM_DETECTORS)) + ". On positive evidence the finding "
            "is recorded automatically and its proof of concept returned."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "detector": {"type": "string", "enum": sorted(PARAM_DETECTORS)},
                "path": {"type": "string", "description": "Path without query, e.g. /product"},
                "param": {"type": "string", "description": "Query parameter name to test"},
            },
            "required": ["detector", "path", "param"],
        },
    },
    {
        "name": "report_finding",
        "description": (
            "Record a vulnerability you confirmed through your own reasoning (use this "
            "only when you have concrete evidence from http_request that a detector did "
            "not already capture). Always include a reproducible proof of concept."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "severity": {"type": "string", "enum": list(SEVERITY_SCORE)},
                "owasp": {"type": "string"},
                "url": {"type": "string"},
                "parameter": {"type": "string"},
                "description": {"type": "string"},
                "evidence": {"type": "string"},
                "poc": {"type": "string"},
                "remediation": {"type": "string"},
            },
            "required": ["title", "severity", "url", "description", "evidence", "poc"],
        },
    },
    {
        "name": "finish",
        "description": "Call when testing is complete. Provide a short summary of what you tested.",
        "input_schema": {
            "type": "object",
            "properties": {"summary": {"type": "string"}},
            "required": ["summary"],
        },
    },
]


class ToolBox:
    def __init__(self, http: HttpClient, endpoints: List[Endpoint], store: FindingStore) -> None:
        self.http = http
        self.endpoints = endpoints
        self.store = store
        self.finished = False
        self.summary = ""

    def dispatch(self, name: str, args: Dict[str, Any]) -> str:
        try:
            handler = getattr(self, "_tool_" + name, None)
            if handler is None:
                return "error: unknown tool {0!r}".format(name)
            return handler(args)
        except ScopeError as e:
            return "blocked: " + str(e)
        except Exception as e:  # keep the loop alive; report the failure to the model
            return "error: {0}: {1}".format(type(e).__name__, e)

    def _tool_http_request(self, args: Dict[str, Any]) -> str:
        method = args.get("method", "GET")
        resp = self.http.request(method, args["path"])
        keep = ("content-type", "location", "set-cookie", "server", "x-powered-by")
        headers = {k: v for k, v in resp.headers.items() if k.lower() in keep}
        body = resp.text[:MAX_BODY]
        if len(resp.text) > MAX_BODY:
            body += "...[truncated]"
        return json.dumps(
            {"status": resp.status_code, "headers": headers, "body": body}
        )

    def _tool_run_detector(self, args: Dict[str, Any]) -> str:
        det = PARAM_DETECTORS.get(args["detector"])
        if det is None:
            return "error: no such detector"
        finding = det(self.http, args["path"], args["param"])
        if finding is None:
            return json.dumps({"found": False})
        added = self.store.add(finding)
        return json.dumps({
            "found": True,
            "new": added,
            "title": finding.title,
            "severity": finding.severity,
            "evidence": finding.evidence,
            "poc": finding.poc,
        })

    def _tool_report_finding(self, args: Dict[str, Any]) -> str:
        finding = Finding(
            title=args["title"],
            severity=args.get("severity", "medium"),
            owasp=args.get("owasp", ""),
            url=args["url"],
            parameter=args.get("parameter"),
            description=args["description"],
            evidence=args["evidence"],
            poc=args["poc"],
            remediation=args.get("remediation", ""),
            detector="agent",
        )
        added = self.store.add(finding)
        return json.dumps({"recorded": True, "new": added})

    def _tool_finish(self, args: Dict[str, Any]) -> str:
        self.finished = True
        self.summary = args.get("summary", "")
        return "ok"


def to_openai_tools(anthropic_tools=None):
    """Convert Anthropic-style tool schemas to the OpenAI/HF function format."""
    anthropic_tools = anthropic_tools or TOOL_SCHEMAS
    out = []
    for t in anthropic_tools:
        out.append({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t.get("input_schema", {"type": "object", "properties": {}}),
            },
        })
    return out


def to_anthropic_tools(openai_tools):
    """Convert OpenAI/HF function schemas back to Anthropic tool-use schemas."""
    out = []
    for t in openai_tools:
        fn = t.get("function", t)
        out.append({
            "name": fn["name"],
            "description": fn.get("description", ""),
            "input_schema": fn.get("parameters", {"type": "object", "properties": {}}),
        })
    return out


# Precomputed OpenAI/HF view of the built-in tools.
TOOL_SCHEMAS_OPENAI = to_openai_tools(TOOL_SCHEMAS)
