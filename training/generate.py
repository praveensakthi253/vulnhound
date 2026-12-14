"""Generate agent fine-tuning trajectories from labeled targets.

For each trajectory we follow the expert policy, actually call the detector
tools against the running target (so observations are real), and record the
(assistant action -> tool result) sequence in the OpenAI/HF tool-use chat
format that TRL's SFTTrainer and most chat templates expect.

Trajectories are generated from the TRAINING suites only (vulnapp + pasteapp).
The forumapp suite is deliberately NOT included here -- it is the held-out test
target, so benchmarking a fine-tuned model on it measures generalisation rather
than memorisation. See training/README.md ("Train / held-out split").

Run (serves each target automatically):
    python -m training.generate --count 300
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
SUITES_DIR = os.path.join(os.path.dirname(HERE), "benchmark", "suites")
# TRAINING targets only. forumapp.json is held out on purpose -- do not add it.
TRAINING_SUITES = [
    os.path.join(SUITES_DIR, "vulnapp.json"),
    os.path.join(SUITES_DIR, "pasteapp.json"),
]
# Held-out TEST targets -- never used for training data.
HELD_OUT_SUITES = [
    os.path.join(SUITES_DIR, "forumapp.json"),
    os.path.join(SUITES_DIR, "apiapp.json"),
]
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


def _generate_for_suite(suite_path: str, n: int, seed: int, no_serve: bool,
                        openai_tools) -> List[dict]:
    """Serve one suite's target and generate n trajectories from it."""
    with open(suite_path) as f:
        suite = json.load(f)
    target = suite["target"]
    name = suite.get("name", os.path.basename(suite_path))

    proc = None
    trajectories = []
    try:
        if suite.get("serve") and not no_serve:
            print("[*] Starting target: {0} ({1})".format(suite["serve"], target))
            proc = serve(suite["serve"])
            if not wait_for(target.rstrip("/") + "/"):
                raise RuntimeError("target {0} did not come up".format(target))

        http = HttpClient(Scope(target))
        endpoints, fingerprint = Recon(http).crawl()
        print("    crawled {0} endpoint(s); generating {1} trajectory(ies) from {2}".format(
            len(endpoints), n, name))
        for j in range(n):
            rng = random.Random(seed + j)
            actions = plan_actions(endpoints, rng, augment=(j > 0))
            messages = build_trajectory(http, endpoints, fingerprint, actions)
            trajectories.append({"suite": name, "tools": openai_tools, "messages": messages})
        http.close()
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
    return trajectories


def _write_sample(path: str, traj: dict) -> None:
    with open(path, "w") as s:
        s.write("# suite: {0}\n\n".format(traj.get("suite", "?")))
        for m in traj["messages"]:
            s.write("### {0}\n".format(m["role"].upper()))
            if m.get("content"):
                s.write(m["content"] + "\n")
            for tc in m.get("tool_calls", []):
                s.write(">> {0}({1})\n".format(
                    tc["function"]["name"], tc["function"]["arguments"]))
            s.write("\n")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="training.generate",
                                description="Synthesize agent fine-tuning trajectories.")
    p.add_argument("--suite", action="append", default=None,
                   help="Training suite JSON (repeatable). Default: the TRAINING_SUITES "
                        "(vulnapp + pasteapp). The held-out forumapp is never a default.")
    p.add_argument("--count", type=int, default=300,
                   help="Total trajectories across all training suites")
    p.add_argument("--val-frac", type=float, default=0.1, help="Validation split fraction")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--out", default=DEFAULT_OUT)
    p.add_argument("--no-serve", action="store_true")
    args = p.parse_args(argv)

    suites = args.suite or list(TRAINING_SUITES)
    held_out = {os.path.abspath(s) for s in HELD_OUT_SUITES}
    for s in suites:
        if os.path.abspath(s) in held_out:
            print("error: {0} is a held-out test target and must not be in training "
                  "data.".format(os.path.basename(s)))
            return 2

    openai_tools = anthropic_tools_to_openai(TOOL_SCHEMAS)
    # Split the total evenly across suites (remainder to the first).
    k = len(suites)
    per = [args.count // k] * k
    for i in range(args.count - sum(per)):
        per[i] += 1

    all_trajs = []  # type: List[dict]
    for i, suite_path in enumerate(suites):
        all_trajs += _generate_for_suite(
            suite_path, per[i], seed=args.seed + i * 10000,
            no_serve=args.no_serve, openai_tools=openai_tools)

    # Shuffle and split train / validation.
    rng = random.Random(args.seed)
    rng.shuffle(all_trajs)
    n_val = int(len(all_trajs) * args.val_frac)
    val, train = all_trajs[:n_val], all_trajs[n_val:]

    os.makedirs(args.out, exist_ok=True)
    train_path = os.path.join(args.out, "trajectories.train.jsonl")
    val_path = os.path.join(args.out, "trajectories.val.jsonl")
    with open(train_path, "w") as f:
        for t in train:
            f.write(json.dumps(t) + "\n")
    with open(val_path, "w") as f:
        for t in val:
            f.write(json.dumps(t) + "\n")
    if train:
        _write_sample(os.path.join(args.out, "sample.txt"), train[0])

    # Per-suite counts for traceability.
    counts = {}  # type: Dict[str, int]
    for t in all_trajs:
        counts[t["suite"]] = counts.get(t["suite"], 0) + 1
    meta = {
        "total": len(all_trajs), "train": len(train), "validation": len(val),
        "val_frac": args.val_frac, "seed": args.seed,
        "train_suites": sorted(counts.keys()), "per_suite": counts,
        "held_out_test_suites": [os.path.basename(s) for s in HELD_OUT_SUITES],
        "note": "Synthetic trajectories from an expert policy; held-out targets never appear here.",
    }
    with open(os.path.join(args.out, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2)

    print("[=] {0} trajectories -> {1} train / {2} val".format(
        len(all_trajs), len(train), len(val)))
    print("[=] per suite: {0}".format(counts))
    print("[=] train: {0}".format(train_path))
    print("[=] val:   {0}".format(val_path))
    print("[=] sample: {0}".format(os.path.join(args.out, "sample.txt")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
