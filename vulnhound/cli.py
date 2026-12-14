"""Command-line entry point for vulnhound."""
import argparse
import datetime
import os
import sys

from . import __version__
from .httpclient import HttpClient, Scope
from .recon import Recon
from .findings import FindingStore
from .scanner import sweep
from .report import write_reports

BANNER = r"""
            _
__   ___   _| |_ __  _ __   ___  _   _ _ __   __| |
\ \ / / | | | | '_ \| '_ \ / _ \| | | | '_ \ / _` |
 \ V /| |_| | | | | | | | | (_) | |_| | | | | (_| |
  \_/  \__,_|_|_| |_|_| |_|\___/ \__,_|_| |_|\__,_|   v{0}
  AI web-app pentest agent -- authorized testing only
""".format(__version__)

CONSENT = (
    "Only scan systems you own or have explicit written permission to test. "
    "vulnhound sends real attack probes to the target."
)


def load_dotenv(path=".env"):
    if not os.path.exists(path):
        return
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())


def build_parser():
    p = argparse.ArgumentParser(
        prog="vulnhound",
        description="An AI agent that pentests a web app you own and reports vulnerabilities.",
        epilog=CONSENT,
    )
    p.add_argument("--target", "-t", required=True,
                   help="Base URL of the app to test, e.g. http://127.0.0.1:8000")
    p.add_argument("--mode", choices=["auto", "agent", "agent-only", "heuristic"],
                   default="auto",
                   help="auto: agent if a backend is ready, else heuristic. "
                        "agent: sweep + model. agent-only: model only (no sweep).")
    p.add_argument("--model", default=None, help="Override the agent model id (anthropic backend)")
    p.add_argument("--backend", choices=["anthropic", "hf"], default="anthropic",
                   help="LLM backend for agent mode: anthropic (Claude) or hf (local model)")
    p.add_argument("--base-model", default=None,
                   help="HF base model id for --backend hf, e.g. Qwen/Qwen2.5-1.5B-Instruct")
    p.add_argument("--adapter", default=None,
                   help="Path to a trained LoRA adapter for --backend hf")
    p.add_argument("--out", default=None, help="Output directory for the report")
    p.add_argument("--max-pages", type=int, default=25, help="Crawl page limit")
    p.add_argument("--max-steps", type=int, default=40, help="Agent step limit")
    p.add_argument("--yes", action="store_true",
                   help="Skip the authorization confirmation prompt")
    p.add_argument("--quiet", "-q", action="store_true", help="Less output")
    return p


def main(argv=None):
    load_dotenv()
    args = build_parser().parse_args(argv)

    def log(msg):
        if not args.quiet:
            print(msg)

    log(BANNER)

    # Authorization gate.
    if not args.yes:
        print(CONSENT)
        try:
            ans = input("Are you authorized to test {0}? [y/N] ".format(args.target)).strip().lower()
        except EOFError:
            ans = ""
        if ans not in ("y", "yes"):
            print("Aborted.")
            return 2

    scope = Scope(args.target)
    http = HttpClient(scope)
    store = FindingStore()

    # Decide mode. Agent mode is available if the chosen backend can run:
    # anthropic needs an API key; hf needs a base model.
    if args.backend == "hf":
        agent_ready = bool(args.base_model)
        agent_need = "--backend hf needs --base-model"
    else:
        agent_ready = bool(os.environ.get("ANTHROPIC_API_KEY"))
        agent_need = "--mode agent needs ANTHROPIC_API_KEY (set it or use --mode heuristic)"
    mode = args.mode
    if mode == "auto":
        mode = "agent" if agent_ready else "heuristic"
    is_agent = mode in ("agent", "agent-only")
    if is_agent and not agent_ready:
        print("error: {0}.".format(agent_need))
        return 2

    log("[*] Target: {0}".format(scope.base_url))
    log("[*] Mode:   {0}".format(mode))

    # Recon.
    log("[*] Crawling...")
    endpoints, fingerprint = Recon(http, max_pages=args.max_pages).crawl()
    log("    found {0} endpoint(s); server: {1}".format(
        len(endpoints), fingerprint.get("server", "?")))

    # Deterministic sweep. Runs for heuristic and agent, but NOT agent-only
    # (there the score must reflect only what the model finds).
    if mode in ("heuristic", "agent"):
        log("[*] Running detector sweep...")
        sweep(http, endpoints, store, log=log)

    summary = ""
    if is_agent:
        from .agent import run_agent, LLMUnavailable, DEFAULT_MODEL
        model = args.model or DEFAULT_MODEL
        label = args.base_model if args.backend == "hf" else model
        log("[*] Launching LLM agent ({0} via {1})...".format(label, args.backend))
        try:
            summary = run_agent(http, endpoints, fingerprint, store,
                                model=model, backend=args.backend,
                                base_model=args.base_model, adapter=args.adapter,
                                max_steps=args.max_steps, log=log)
        except LLMUnavailable as e:
            # Fail loudly: do not silently fall back to heuristic results.
            print("error: agent backend failed to run: {0}".format(e))
            print("       (no report written)")
            http.close()
            return 3

    # Report.
    out_dir = args.out or os.path.join(
        "vulnhound_runs", datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    paths = write_reports(store, scope.base_url, out_dir, summary=summary, mode=mode)

    log("")
    counts = store.counts_by_severity()
    log("[=] {0} finding(s): {1}".format(
        len(store),
        ", ".join("{0} {1}".format(v, k) for k, v in counts.items() if v) or "none"))
    log("[=] Report:  {0}".format(paths["markdown"]))
    log("[=] JSON:    {0}".format(paths["json"]))
    log("[*] {0} HTTP request(s) sent.".format(http.request_count))
    http.close()

    # Non-zero exit when something was found (useful in CI).
    return 1 if len(store) else 0


if __name__ == "__main__":
    sys.exit(main())
