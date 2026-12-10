"""The LLM-driven pentest agent loop.

Given recon results, the agent reasons about which parameters look risky, calls
detectors and raw HTTP requests to confirm, and records findings with proofs of
concept. It is deliberately scoped to one authorized target.
"""
import json
import os
from typing import List, Optional

from .httpclient import HttpClient
from .recon import Endpoint
from .findings import FindingStore
from .tools import TOOL_SCHEMAS, ToolBox

DEFAULT_MODEL = os.environ.get("VULNHOUND_MODEL", "claude-sonnet-5-5")

SYSTEM_PROMPT = """You are vulnhound, an autonomous web application penetration-testing agent.
You are testing ONE target that the operator is authorized to assess. Stay on that host.

Your job: find real, demonstrable vulnerabilities and prove each with a reproducible
proof of concept. Favour confirmed findings over speculation. Be efficient with requests.

Method:
1. Review the recon summary (endpoints and their parameters).
2. For each parameter that could be risky, run the matching detector (reflected_xss,
   sqli, open_redirect, idor). Detectors record confirmed findings for you.
3. Use http_request to investigate anything a detector cannot cover (e.g. confirm an
   IDOR actually leaks another user's data, chain bugs, inspect unusual responses).
   When you confirm something a detector missed, call report_finding with evidence.
4. Do not perform destructive actions. Do not try to exfiltrate real data beyond what
   is needed to prove a bug.
5. When you have covered the attack surface, call finish with a short summary.

Keep going until you call finish. Think briefly between tool calls."""


class LLMUnavailable(Exception):
    pass


def run_agent(
    http: HttpClient,
    endpoints: List[Endpoint],
    fingerprint: dict,
    store: FindingStore,
    model: str = DEFAULT_MODEL,
    max_steps: int = 40,
    log=lambda m: None,
) -> str:
    try:
        import anthropic
    except ImportError:
        raise LLMUnavailable("anthropic SDK not installed")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise LLMUnavailable("ANTHROPIC_API_KEY is not set")

    client = anthropic.Anthropic()
    box = ToolBox(http, endpoints, store)

    recon_text = _format_recon(http.scope.base_url, endpoints, fingerprint, store)
    messages = [{"role": "user", "content": recon_text}]

    steps = 0
    while not box.finished and steps < max_steps:
        steps += 1
        resp = client.messages.create(
            model=model,
            max_tokens=1500,
            system=SYSTEM_PROMPT,
            tools=TOOL_SCHEMAS,
            messages=messages,
        )
        messages.append({"role": "assistant", "content": resp.content})

        tool_results = []
        for block in resp.content:
            if block.type == "text" and block.text.strip():
                log("  [agent] " + block.text.strip().replace("\n", " ")[:200])
            elif block.type == "tool_use":
                log("  [tool] {0}({1})".format(block.name, _short(block.input)))
                result = box.dispatch(block.name, block.input or {})
                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": result,
                })

        if box.finished:
            break
        if not tool_results:
            # Model produced no tool call and did not finish; nudge once, then stop.
            messages.append({
                "role": "user",
                "content": "If you are done, call finish. Otherwise continue testing.",
            })
            continue
        messages.append({"role": "user", "content": tool_results})

    return box.summary or "Agent stopped after {0} steps.".format(steps)


def _format_recon(base_url, endpoints: List[Endpoint], fingerprint: dict,
                  store: FindingStore) -> str:
    lines = ["Target: {0}".format(base_url),
             "Fingerprint: {0}".format(json.dumps(fingerprint)),
             "",
             "Discovered endpoints:"]
    for ep in endpoints:
        params = ", ".join(ep.params) if ep.params else "(none)"
        lines.append("  {0} {1}   params: {2}".format(ep.method, ep.path, params))
    if len(store):
        lines.append("")
        lines.append("A heuristic sweep already recorded these (confirm/expand, don't duplicate):")
        for f in store.findings:
            lines.append("  - {0} on {1} [{2}]".format(f.title, f.parameter or f.url, f.severity))
    lines.append("")
    lines.append("Begin testing. Call finish when the attack surface is covered.")
    return "\n".join(lines)


def _short(obj) -> str:
    s = json.dumps(obj) if not isinstance(obj, str) else obj
    return s if len(s) <= 120 else s[:117] + "..."
