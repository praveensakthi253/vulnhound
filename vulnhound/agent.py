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
from .tools import TOOL_SCHEMAS_OPENAI, ToolBox
from .backends import get_backend, BackendUnavailable

DEFAULT_MODEL = os.environ.get("VULNHOUND_MODEL", "claude-sonnet-5-5")

# Names the agent is allowed to call; used to measure valid tool-call rate.
KNOWN_TOOLS = {t["function"]["name"] for t in TOOL_SCHEMAS_OPENAI}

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
    backend: str = "anthropic",
    base_model: Optional[str] = None,
    adapter: Optional[str] = None,
    backend_obj=None,
    trace: Optional[list] = None,
    max_steps: int = 40,
    log=lambda m: None,
) -> str:
    """Drive the tool-use loop with the chosen LLM backend.

    backend="anthropic" uses Claude; backend="hf" runs a local open-weights
    model (base_model + optional LoRA adapter). Pass backend_obj to inject a
    backend instance directly (used by the decision-eval and tests). The loop
    itself is identical -- only how the next step is produced differs.

    If `trace` is a list, one record per model step is appended to it:
    {"calls": [{"name", "args", "known", "error"}, ...]}. This lets callers
    measure tool-choice accuracy, valid tool-call rate and step counts without
    the LLM-specific plumbing leaking out.
    """
    if backend_obj is not None:
        llm = backend_obj
    else:
        try:
            llm = get_backend(backend, model=model, base_model=base_model, adapter=adapter)
        except BackendUnavailable as e:
            raise LLMUnavailable(str(e))

    box = ToolBox(http, endpoints, store)
    recon_text = _format_recon(http.scope.base_url, endpoints, fingerprint, store)
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": recon_text},
    ]

    steps = 0
    while not box.finished and steps < max_steps:
        steps += 1
        step = llm.step(messages, TOOL_SCHEMAS_OPENAI)

        if step.text.strip():
            log("  [agent] " + step.text.strip().replace("\n", " ")[:200])
        messages.append({
            "role": "assistant",
            "content": step.text,
            "tool_calls": [{
                "id": tc.id, "type": "function",
                "function": {"name": tc.name, "arguments": json.dumps(tc.arguments)},
            } for tc in step.tool_calls],
        })

        record = {"calls": []}  # type: dict
        if not step.tool_calls:
            # Model produced no tool call and did not finish; nudge once, then stop.
            if trace is not None:
                trace.append(record)
            messages.append({
                "role": "user",
                "content": "If you are done, call finish. Otherwise continue testing.",
            })
            continue

        for tc in step.tool_calls:
            log("  [tool] {0}({1})".format(tc.name, _short(tc.arguments)))
            result = box.dispatch(tc.name, tc.arguments or {})
            record["calls"].append({
                "name": tc.name,
                "args": tc.arguments,
                "known": tc.name in KNOWN_TOOLS,
                "error": isinstance(result, str) and result.startswith("error:"),
            })
            messages.append({
                "role": "tool",
                "tool_call_id": tc.id,
                "name": tc.name,
                "content": result,
            })
            if box.finished:
                break
        if trace is not None:
            trace.append(record)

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
