# 🐺 vulnhound

**An AI agent that penetration-tests web apps you own and reports vulnerabilities with proof-of-concept exploits.**

vulnhound crawls a target, reasons about its attack surface with an LLM, confirms
real bugs by actually exercising them, and writes a report where every finding
comes with a reproducible proof of concept — not just a "this might be vulnerable"
guess from reading source code.

> ⚠️ **Authorized testing only.** vulnhound sends real attack probes. Only point it
> at systems you own or have explicit, written permission to test. It ships with a
> deliberately vulnerable practice app so you have a legal target out of the box.

---

## Why

Static scanners flag *possible* issues and drown you in false positives. vulnhound
takes the dynamic-testing approach: it treats the running app as a black/grey box,
tries things, and only reports what it can **demonstrate**. It's a compact,
readable take on the "autonomous AI pentester" idea — built to be understood, not
just used.

## How it works

```
  target URL
      │
      ▼
 ┌─────────┐   endpoints + params + fingerprint
 │  recon  │ ───────────────────────────────────┐
 └─────────┘                                     ▼
                                          ┌──────────────┐
 ┌───────────────┐   confirmed findings   │  LLM agent   │  reasons, picks probes
 │ detector sweep│ ─────────────────────▶ │ (tool loop)  │  calls tools to confirm
 └───────────────┘   (deterministic floor)└──────┬───────┘
      │                                          │ http_request / run_detector
      │                                          │ report_finding / finish
      ▼                                          ▼
 ┌──────────────────────────── findings store ──────────────────────────┐
 │  severity · OWASP tag · evidence · proof-of-concept · remediation     │
 └───────────────────────────────┬───────────────────────────────────────┘
                                  ▼
                        report.md  +  findings.json
```

1. **Recon** (`recon.py`) crawls the target with the stdlib HTML parser and extracts
   endpoints, query parameters and form fields.
2. **Detector sweep** (`scanner.py` + `detectors.py`) runs every detector against
   every discovered parameter. This is deterministic and needs no API key — a
   reliable floor of findings.
3. **LLM agent** (`agent.py`) gets the recon summary and the sweep results, then
   drives a tool-use loop: it inspects responses with `http_request`, runs detectors
   on parameters it finds suspicious, and records anything the sweep missed with
   `report_finding`. It stays scoped to the one authorized host.
4. **Report** (`report.py`) renders Markdown + JSON, sorted by severity.

### Detectors (current set)

| Detector | Class | OWASP |
| --- | --- | --- |
| `sqli` | Error-based SQL injection | A03 Injection |
| `reflected_xss` | Reflected XSS | A03 Injection |
| `open_redirect` | Open redirect | A01 Broken Access Control |
| `idor` | Insecure Direct Object Reference (heuristic) | A01 Broken Access Control |
| `security_headers` | Missing hardening headers | A05 Misconfiguration |

Each detector is small, non-destructive, and builds a `Finding` with a
copy-pasteable `curl` PoC only when it has positive evidence.

## Install

```bash
git clone <your-repo-url> vulnhound && cd vulnhound
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"      # [dev] includes Flask for the practice target
```

Requires Python 3.9+. For LLM agent mode, set an Anthropic key:

```bash
cp .env.example .env         # then edit, or just export the vars
export ANTHROPIC_API_KEY=sk-ant-...
export VULNHOUND_MODEL=claude-sonnet-5-5   # optional
```

## Quickstart (against the bundled practice app)

In one terminal, start the deliberately vulnerable target:

```bash
python -m targets.vulnapp.app        # serves http://127.0.0.1:8000
```

In another, scan it:

```bash
vulnhound --target http://127.0.0.1:8000
```

- With no API key it runs the **heuristic** sweep.
- With a key it runs the full **LLM agent** (`--mode auto` picks automatically).
- Force a mode with `--mode heuristic` or `--mode agent`.

You'll get output like:

```
[=] 9 finding(s): 1 critical, 3 high, 1 medium, 4 low
[=] Report:  vulnhound_runs/20261209-130418/report.md
```

The report includes PoCs that actually work, e.g. the SQLi finding's proof
dumps a hidden admin row:

```bash
curl -s "http://127.0.0.1:8000/product?id=0 OR 1=1"   # → "Internal Admin Tool"
```

## Example output

A full sample run against the bundled target is committed under
[`examples/sample-run/`](examples/sample-run/) — see
[`report.md`](examples/sample-run/report.md) for the rendered Markdown and
[`findings.json`](examples/sample-run/findings.json) for the machine-readable
version. It's the heuristic sweep (no API key), so you can see the shape of the
output without running anything.

## Benchmark

vulnhound ships with an evaluation harness so its detection quality is
*measured*, not asserted. Each suite under `benchmark/suites/` is a labeled
target — a ground-truth list of the vulnerabilities that really exist — and the
harness matches findings against it, counting true positives, false positives
and false negatives, then scoring precision / recall / F1 per class.

```bash
python -m benchmark                 # auto-starts the practice target and scores
python -m benchmark --mode agent    # score the LLM agent instead of the sweep
```

Latest run against the bundled target
([full scorecard](benchmark/results/scorecard.md)):

| Precision | Recall | F1 | TP | FP | FN |
| --- | --- | --- | --- | --- | --- |
| 88.9% | 100.0% | 0.94 | 8 | 1 | 0 |

The single false positive is the `idor` heuristic flagging the product-catalog
endpoint (public data, not a real IDOR) — a known limitation the harness makes
visible rather than hiding. Honest numbers beat a suspicious 100%. Adding a new
labeled target is just another JSON file in `benchmark/suites/`.

## Usage

```
vulnhound --target URL [options]

  -t, --target URL     base URL of the app to test (required)
      --mode MODE      auto (default) | agent | heuristic
      --model ID       override the agent model
      --out DIR        report output directory
      --max-pages N    crawl limit (default 25)
      --max-steps N    agent step limit (default 40)
      --yes            skip the authorization prompt
  -q, --quiet          less output
```

Exits non-zero when findings are present, so it can gate CI.

## Safety & scope

- Every run asks you to confirm authorization (skip with `--yes` in automation).
- `HttpClient` refuses any request that would leave the target host, so the agent
  can't wander off-scope.
- Detectors are non-destructive probes; they confirm a bug class, they don't try
  to damage data.

## Limitations (honest list)

- HTTP-level only — no headless browser yet, so DOM-based XSS and JS-heavy SPAs are
  out of reach.
- `idor` is a heuristic (gated to identifier-like params) and is marked
  *needs manual confirmation* in the report.
- No authenticated/session handling yet.

## Roadmap

- [ ] Headless-browser tool (Playwright) for DOM XSS and client-side bugs
- [ ] Authenticated scans (login flow + session reuse)
- [ ] More detectors: SSRF, SSTI, CSRF, mass assignment
- [ ] Pluggable LLM providers via LiteLLM
- [ ] GitHub Action for PR-scoped scans

## License

MIT. Built as a portfolio project to explore autonomous security agents.
