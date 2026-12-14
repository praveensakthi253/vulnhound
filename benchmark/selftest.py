"""CPU self-test: everything that can run without a GPU.

Proves the pieces the Colab notebook relies on actually work here:
  * the pure decision scorer (score_decisions),
  * the agent-only loop + decision eval, driven by a scripted fake model,
  * the heuristic benchmark on both held-out targets.

It does NOT load any model weights. Run:  python -m benchmark.selftest
Exits non-zero if any check fails.
"""
import json
import os
import sys

from vulnhound.httpclient import HttpClient, Scope
from vulnhound.recon import Recon
from vulnhound.findings import FindingStore
from vulnhound.scanner import sweep

from .run import serve, wait_for
from .harness import score
from .decision_eval import run_decision_eval, score_decisions
from .fake_backend import ScriptedBackend

HERE = os.path.dirname(os.path.abspath(__file__))
SUITES = os.path.join(HERE, "suites")
HELD_OUT = ["forumapp.json", "apiapp.json"]

_failures = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print("  [{0}] {1}{2}".format(status, name, "  -- " + detail if detail else ""))
    if not cond:
        _failures.append(name)


def test_score_decisions_pure():
    print("score_decisions (pure):")
    expected = [
        {"class": "sqli", "path": "/a", "param": "x"},
        {"class": "xss", "path": "/b", "param": "y"},
    ]
    decoys = [{"path": "/d", "param": "z"}]
    # Model: right detector on x, WRONG detector on y, one bad call, finishes.
    trace = [
        {"calls": [{"name": "run_detector", "args": {"detector": "sqli", "path": "/a", "param": "x"}, "known": True, "error": False}]},
        {"calls": [{"name": "run_detector", "args": {"detector": "idor", "path": "/b", "param": "y"}, "known": True, "error": False}]},
        {"calls": [{"name": "scan_all", "args": {}, "known": False, "error": True}]},
        {"calls": []},  # empty step
        {"calls": [{"name": "finish", "args": {}, "known": True, "error": False}]},
    ]
    recorded = [("/d", "z")]  # a false finding on the decoy
    m = score_decisions(expected, decoys, trace, recorded)
    check("tool_choice 1/2 = 0.5", m["tool_choice_accuracy"] == 0.5, str(m["tool_choice_accuracy"]))
    check("decoy_fp 1/1 = 1.0", m["decoy_fp_rate"] == 1.0)
    check("valid_tool_call_rate 3/4 = 0.75", m["valid_tool_call_rate"] == 0.75,
          str(m["tool_calls"]))
    check("empty_step_rate 1/5 = 0.2", abs(m["empty_step_rate"] - 0.2) < 1e-9)
    check("steps == 5", m["steps"] == 5)
    check("finished True", m["finished"] is True)


def test_scripted_eval(suite_name, inject_bad):
    label = suite_name + (" (bad)" if inject_bad else " (good)")
    print("scripted agent-only decision eval on " + label + ":")
    with open(os.path.join(SUITES, suite_name)) as f:
        suite = json.load(f)
    m = run_decision_eval(
        suite, backend_factory=lambda eps: ScriptedBackend(eps, inject_bad=inject_bad))
    print("    ", {k: m[k] for k in ("tool_choice_accuracy", "decoy_fp_rate",
          "valid_tool_call_rate", "empty_step_rate", "steps", "finished")})
    check(label + " tool_choice == 1.0", m["tool_choice_accuracy"] == 1.0)
    check(label + " decoy_fp == 0.0", m["decoy_fp_rate"] == 0.0)
    check(label + " finished", m["finished"] is True)
    if inject_bad:
        check(label + " valid_rate < 1.0", m["valid_tool_call_rate"] < 1.0,
              str(m["valid_tool_call_rate"]))
    else:
        check(label + " valid_rate == 1.0", m["valid_tool_call_rate"] == 1.0)


def test_heuristic(suite_name):
    print("heuristic benchmark on " + suite_name + ":")
    with open(os.path.join(SUITES, suite_name)) as f:
        suite = json.load(f)
    target = suite["target"]
    proc = serve(suite["serve"])
    try:
        if not wait_for(target.rstrip("/") + "/"):
            check(suite_name + " served", False, "did not come up")
            return
        http = HttpClient(Scope(target))
        store = FindingStore()
        endpoints, _ = Recon(http).crawl()
        sweep(http, endpoints, store)
        http.close()
        res = score(suite["expected"], store.findings)
        o = res.overall
        print("    precision={0:.2f} recall={1:.2f} f1={2:.2f} (tp={3} fp={4} fn={5})".format(
            o.precision, o.recall, o.f1, o.tp, o.fp, o.fn))
        check(suite_name + " recall 1.0 (all real bugs found)", o.recall == 1.0)
        check(suite_name + " precision 1.0 (decoys quiet)", o.precision == 1.0)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def main():
    test_score_decisions_pure()
    for s in HELD_OUT:
        test_scripted_eval(s, inject_bad=False)
    test_scripted_eval(HELD_OUT[0], inject_bad=True)
    for s in HELD_OUT:
        test_heuristic(s)
    print()
    if _failures:
        print("SELFTEST FAILED: {0}".format(", ".join(_failures)))
        return 1
    print("SELFTEST PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
