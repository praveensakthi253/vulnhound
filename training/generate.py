"""Generate agent fine-tuning trajectories from a labeled target.

For each trajectory we follow the expert policy, actually call the detector
tools against the running target (so observations are real), and record the
(assistant action -> tool result) sequence in the OpenAI/HF tool-use chat
format that TRL's SFTTrainer and most chat templates expect.

Run (serves the target automatically):
    python -m training.generate --count 80

Diversity caveat: all trajectories here come from ONE practice app. Real
generalisation needs more labeled targets -- add suites under benchmark/suites/
and pass --suite to mix them in.
"""
import argparse
import json
import os
import random
import sys
from typing import Dict, List

from vulnhound.httpclient import HttpClient, Scope
from vulnhound.recon import Recon
from vulnhound.findings import FindingStore
from vulnhound.tools import TOOL_SCHEMAS, ToolBox
from vulnhound.agent import SYSTEM_PROMPT, _format_recon

from .policy import plan_actions, rationale
# Reuse the benchmark runner's serve/wait helpers so behaviour matches.
from benchmark.run import serve, wait_for

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SUITE = os.path.join(os.path.dirname(HERE), "benchmark", "suites", "vulnapp.json")
DEFAULT_OUT = os.path.join(HERE, "data")


def anthropic_tools_to_openai(tools: List[dict]) -> List[dict]:
    """Convert our Anthropic-style tool schemas to the OpenAI/HF function format."""
    out = []
    for t in tools:
        out.append({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t.get("input_schema", {"type": "object", "properties": {}}),
            },
        })
    return out


def _summary(store: FindingStore) -> str:
    if not len(store):
        return "Completed testing; no vulnerabilities confirmed on the tested parameters."
    titles = sorted({f.title for f in store.findings})
    return "Completed testing. Confirmed {0} finding(s): {1}.".format(
        len(store), "; ".join(titles))


def build_trajectory(http: HttpClient, endpoints, fingerprint,
                     actions: List[Dict[str, str]]) -> List[dict]:
    store = FindingStore()
    box = ToolBox(http, endpoints, store)

    recon_text = _format_recon(http.scope.base_url, endpoints, fingerprint, FindingStore())
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": recon_text},
    ]

    counter = 0
    for act in actions:
        counter += 1
        cid = "call_{0:04d}".format(counter)
        args = {"detector": act["detector"], "path": act["path"], "param": act["param"]}
        messages.append({
            "role": "assistant",
            "content": rationale(act["detector"], act["param"]),
            "tool_calls": [{
                "id": cid,
                "type": "function",
                "function": {"name": "run_detector", "arguments": json.dumps(args)},
            }],
        })
        result = box.dispatch("run_detector", args)
        messages.append({
            "role": "tool",
            "tool_call_id": cid,
            "name": "run_detector",
            "content": result,
        })

    # Close with a finish call.
    counter += 1
    cid = "call_{0:04d}".format(counter)
    summary = _summary(store)
    messages.append({
        "role": "assistant",
        "content": "Attack surface covered; summarising.",
        "tool_calls": [{
            "id": cid, "type": "function",
            "function": {"name": "finish", "arguments": json.dumps({"summary": summary})},
        }],
    })
    messages.append({"role": "tool", "tool_call_id": cid, "name": "finish", "content": "ok"})
    return messages


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="training.generate",
                                description="Synthesize agent fine-tuning trajectories.")
    p.add_argument("--suite", default=DEFAULT_SUITE)
    p.add_argument("--count", type=int, default=80, help="Number of trajectories")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--out", default=DEFAULT_OUT)
    p.add_argument("--no-serve", action="store_true")
    args = p.parse_args(argv)

    with open(args.suite) as f:
        suite = json.load(f)
    target = suite["target"]

    proc = None
    try:
        if suite.get("serve") and not args.no_serve:
            print("[*] Starting target: {0}".format(suite["serve"]))
            proc = serve(suite["serve"])
            if not wait_for(target.rstrip("/") + "/"):
                print("error: target did not come up"); return 2

        scope = Scope(target)
        http = HttpClient(scope)
        endpoints, fingerprint = Recon(http).crawl()
        print("[*] Crawled {0} endpoint(s); generating {1} trajectory(ies)...".format(
            len(endpoints), args.count))

        openai_tools = anthropic_tools_to_openai(TOOL_SCHEMAS)
        os.makedirs(args.out, exist_ok=True)
        jsonl_path = os.path.join(args.out, "trajectories.jsonl")

        total_actions = 0
        with open(jsonl_path, "w") as out:
            for t in range(args.count):
                rng = random.Random(args.seed + t)
                actions = plan_actions(endpoints, rng, augment=(t > 0))
                total_actions += len(actions)
                messages = build_trajectory(http, endpoints, fingerprint, actions)
                out.write(json.dumps({"tools": openai_tools, "messages": messages}) + "\n")

        http.close()

        # A readable sample of the first trajectory.
        sample_path = os.path.join(args.out, "sample.txt")
        with open(jsonl_path) as f:
            first = json.loads(f.readline())
        with open(sample_path, "w") as s:
            for m in first["messages"]:
                s.write("### {0}\n".format(m["role"].upper()))
                if m.get("content"):
                    s.write(m["content"] + "\n")
                for tc in m.get("tool_calls", []):
                    s.write(">> {0}({1})\n".format(
                        tc["function"]["name"], tc["function"]["arguments"]))
                s.write("\n")

        print("[=] Wrote {0} trajectories to {1}".format(args.count, jsonl_path))
        print("[=] ~{0:.1f} actions/trajectory; readable sample: {1}".format(
            total_actions / max(args.count, 1), sample_path))
        return 0
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
