"""Decision-level evaluation of the agent on a held-out target.

F1 over ~6 labels is coarse. This measures what the *model* actually decided:

  * tool_choice_accuracy -- of the vulnerable parameters, for how many did the
    model run the correct detector (e.g. sqli on the SQLi param)?
  * decoy_fp_rate        -- of the safe decoy parameters, for how many did the
    model record a finding? (should be 0)
  * valid_tool_call_rate -- of the tool calls the model emitted, how many parse
    and use a real tool name without a dispatch error?
  * empty_step_rate      -- fraction of model turns that produced no tool call.
  * steps                -- model turns taken; finished -- did it call finish?

Runs in agent-only mode (no heuristic sweep), so every recorded finding is the
model's own. `score_decisions` is a pure function, unit-tested without a model.
"""
import argparse
import json
import os
import sys
from typing import Dict, List, Optional
from urllib.parse import urlparse

from vulnhound.httpclient import HttpClient, Scope
from vulnhound.recon import Recon
from vulnhound.findings import FindingStore
from vulnhound.agent import run_agent

from .harness import _norm_path
from .run import serve, wait_for

PARAM_CLASSES = {"xss", "sqli", "open_redirect", "idor"}
CLASS_TO_DETECTOR = {
    "xss": "reflected_xss",
    "sqli": "sqli",
    "open_redirect": "open_redirect",
    "idor": "idor",
}


def score_decisions(expected: List[dict], decoys: List[dict],
                    trace: List[dict], recorded: List[tuple]) -> Dict:
    """Pure scoring. `recorded` is a list of (path, param) the model flagged."""
    expected_params = [e for e in expected
                       if e.get("param") and e.get("class") in PARAM_CLASSES]
    calls = [c for step in trace for c in step.get("calls", [])]
    total_steps = len(trace)

    # tool-choice: did the model run the right detector on each vulnerable param?
    correct = 0
    missed = []  # type: List[dict]
    for e in expected_params:
        want_det = CLASS_TO_DETECTOR[e["class"]]
        want_path, want_param = _norm_path(e["path"]), e["param"]
        got = any(
            c["name"] == "run_detector" and not c["error"]
            and (c["args"] or {}).get("detector") == want_det
            and _norm_path((c["args"] or {}).get("path", "")) == want_path
            and (c["args"] or {}).get("param") == want_param
            for c in calls
        )
        correct += 1 if got else 0
        if not got:
            missed.append({"class": e["class"], "path": want_path, "param": want_param})

    # decoy false positives: recorded findings landing on a decoy parameter.
    rec = {(_norm_path(p), q) for (p, q) in recorded}
    decoy_keys = [(_norm_path(d["path"]), d["param"]) for d in decoys]
    decoy_hits = [d for d in decoy_keys if d in rec]

    valid = sum(1 for c in calls if c["known"] and not c["error"])
    empty_steps = sum(1 for step in trace if not step.get("calls"))

    def rate(n, d):
        return (n / d) if d else None

    return {
        "tool_choice_accuracy": rate(correct, len(expected_params)),
        "tool_choice": {"correct": correct, "total": len(expected_params),
                        "missed": missed},
        "decoy_fp_rate": rate(len(decoy_hits), len(decoy_keys)),
        "decoy_fp": {"hits": len(decoy_hits), "total": len(decoy_keys),
                     "where": [{"path": p, "param": q} for p, q in decoy_hits]},
        "valid_tool_call_rate": rate(valid, len(calls)),
        "tool_calls": {"valid": valid, "total": len(calls)},
        "empty_step_rate": rate(empty_steps, total_steps),
        "steps": total_steps,
        "finished": any(c["name"] == "finish" for c in calls),
    }


def _recorded_pairs(store: FindingStore) -> List[tuple]:
    pairs = []
    for f in store.findings:
        if f.parameter:
            pairs.append((urlparse(f.url).path, f.parameter))
    return pairs


def run_decision_eval(suite: dict, backend: str = "hf", base_model=None,
                      adapter=None, backend_factory=None, no_serve=False,
                      max_steps: int = 40) -> Dict:
    """Serve the target, run the agent (agent-only), and score its decisions."""
    target = suite["target"]
    proc = None
    try:
        if suite.get("serve") and not no_serve:
            proc = serve(suite["serve"])
            if not wait_for(target.rstrip("/") + "/"):
                raise RuntimeError("target {0} did not come up".format(target))

        http = HttpClient(Scope(target))
        endpoints, fingerprint = Recon(http).crawl()
        store = FindingStore()
        trace = []  # type: List[dict]

        backend_obj = backend_factory(endpoints) if backend_factory else None
        # A backend error propagates -- callers must fail loudly.
        run_agent(http, endpoints, fingerprint, store,
                  backend=backend, base_model=base_model, adapter=adapter,
                  backend_obj=backend_obj, trace=trace, max_steps=max_steps)
        http.close()

        metrics = score_decisions(
            suite.get("expected", []), suite.get("decoys", []),
            trace, _recorded_pairs(store))
        metrics["suite"] = suite.get("name")
        metrics["target"] = target
        return metrics
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()


def format_metrics(m: Dict) -> str:
    def pct(x):
        return "n/a" if x is None else "{0:.1f}%".format(100 * x)
    lines = [
        "# decision-level eval: {0}".format(m.get("suite")),
        "",
        "| metric | value |",
        "| --- | --- |",
        "| tool-choice accuracy | {0} ({1}/{2}) |".format(
            pct(m["tool_choice_accuracy"]), m["tool_choice"]["correct"],
            m["tool_choice"]["total"]),
        "| decoy false-positive rate | {0} ({1}/{2}) |".format(
            pct(m["decoy_fp_rate"]), m["decoy_fp"]["hits"], m["decoy_fp"]["total"]),
        "| valid tool-call rate | {0} ({1}/{2}) |".format(
            pct(m["valid_tool_call_rate"]), m["tool_calls"]["valid"],
            m["tool_calls"]["total"]),
        "| empty-step rate | {0} |".format(pct(m["empty_step_rate"])),
        "| steps | {0} |".format(m["steps"]),
        "| called finish | {0} |".format(m["finished"]),
    ]
    if m["tool_choice"]["missed"]:
        lines += ["", "Missed (no correct detector run):"]
        for x in m["tool_choice"]["missed"]:
            lines.append("- {0} on {1} ({2})".format(x["class"], x["param"], x["path"]))
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="benchmark.decision_eval",
        description="Decision-level evaluation of the agent on a held-out target.")
    p.add_argument("--suite", required=True)
    p.add_argument("--backend", choices=["anthropic", "hf"], default="hf")
    p.add_argument("--base-model", default=None)
    p.add_argument("--adapter", default=None)
    p.add_argument("--no-serve", action="store_true")
    p.add_argument("--out", default=None, help="Directory for the eval json/md")
    args = p.parse_args(argv)

    with open(args.suite) as f:
        suite = json.load(f)

    try:
        metrics = run_decision_eval(
            suite, backend=args.backend, base_model=args.base_model,
            adapter=args.adapter, no_serve=args.no_serve)
    except Exception as e:
        print("error: decision eval failed: {0}: {1}".format(type(e).__name__, e))
        print("       (no eval written)")
        return 3

    print(format_metrics(metrics))
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "decision_eval.json"), "w") as f:
            json.dump(metrics, f, indent=2)
        with open(os.path.join(args.out, "decision_eval.md"), "w") as f:
            f.write(format_metrics(metrics))
    return 0


if __name__ == "__main__":
    sys.exit(main())
