# vulnhound

A web application vulnerability scanner that confirms each bug by exploiting it, and writes a report with a working proof of concept for every finding.

> **Authorised testing only.** vulnhound sends real attack payloads. Run it only against systems you own or have written permission to test. The repo includes a deliberately vulnerable practice app to test against.

## Why I built it

Most scanners I tried during my studies flagged many "possible" issues that turned out to be false positives, and checking each one by hand took longer than the scan. I wanted a scanner that only reports what it can prove, gives me a `curl` command to reproduce it, and tells me how accurate it is.

## What it does

1. **Recon** (`recon.py`): crawls the target and collects endpoints, query parameters and form fields.
2. **Detector sweep** (`scanner.py`, `detectors.py`): runs every detector against every parameter it found. This step needs no API key.
3. **LLM agent** (`agent.py`, optional): reviews the recon and sweep results, sends extra requests to parameters that look suspicious, and records anything the sweep missed. It can only send requests to the target host.
4. **Report** (`report.py`): writes `report.md` and `findings.json`, sorted by severity.

### Detectors

| Detector | Vulnerability | OWASP Top 10 |
| --- | --- | --- |
| `sqli` | Error-based SQL injection | A03 Injection |
| `reflected_xss` | Reflected cross-site scripting | A03 Injection |
| `open_redirect` | Open redirect | A01 Broken Access Control |
| `idor` | Insecure direct object reference (heuristic) | A01 Broken Access Control |
| `security_headers` | Missing security headers | A05 Security Misconfiguration |

Each detector sends harmless probes and only creates a finding when it has evidence.

## Results

I wrote a benchmark that runs the scanner against a target whose vulnerabilities are known, and counts what it found, missed and wrongly reported. On the bundled practice app (heuristic mode):

| Precision | Recall | F1 | Found | False positives | Missed |
| --- | --- | --- | --- | --- | --- |
| 88.9% | 100% | 0.94 | 8 | 1 | 0 |

The false positive is the `idor` detector flagging the public product catalogue, which is not a real IDOR. Full results: [benchmark/results/scorecard.md](benchmark/results/scorecard.md).

## Getting started

Requires Python 3.9 or later.

```bash
git clone https://github.com/praveensakthi253/vulnhound.git && cd vulnhound
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

Start the practice app in one terminal:

```bash
python -m targets.vulnapp.app        # http://127.0.0.1:8000
```

Scan it from another:

```bash
vulnhound --target http://127.0.0.1:8000
```

Without an API key it runs the detector sweep only (`--mode heuristic`). To use the LLM agent as well, copy `.env.example` to `.env` and add an Anthropic API key (`--mode agent`).

Example: the SQL injection finding's proof of concept returns a hidden admin record.

```bash
curl -s "http://127.0.0.1:8000/product?id=0 OR 1=1"
```

A full sample report is in [examples/sample-run/](examples/sample-run/report.md).

To rerun the benchmark:

```bash
python -m benchmark                  # detector sweep
python -m benchmark --mode agent     # LLM agent
```

## Options

```
vulnhound --target URL [options]

  -t, --target URL     base URL of the app to test (required)
      --mode MODE      auto (default) | agent | heuristic
      --model ID       model for the agent
      --out DIR        report folder
      --max-pages N    crawl limit (default 25)
      --max-steps N    agent step limit (default 40)
      --yes            skip the authorisation prompt
  -q, --quiet          less output
```

The exit code is non-zero when findings are present, so it can fail a CI job.

## Safety

- Every run asks you to confirm that you are authorised to test the target.
- The HTTP client refuses requests to any host other than the target.
- Detectors confirm a vulnerability without changing or deleting data.

## Limitations

- HTTP only, with no browser, so DOM-based XSS and JavaScript-heavy single-page apps are not covered.
- The `idor` detector is a heuristic, and its findings are marked as needing manual confirmation.
- No support yet for scanning pages behind a login.

## Training a local model

The agent can run on Claude, but there's also a pipeline to fine-tune a small
open-weights model to drive it — so it needs no paid API and so there's a model
that's mine. Training data is synthesised from the labeled benchmark targets
with an expert policy (no API key needed), and a LoRA adapter is trained on a
free Colab GPU, then scored against the API agent using the same benchmark.

```bash
python -m training.generate --count 80   # build the dataset (runs locally)
```

See [`training/README.md`](training/README.md) for the full pipeline, the Colab
training step, and honest notes on its limits.

## Next steps

- Browser-based testing with Playwright, for DOM XSS
- Scans that log in and reuse the session
- More detectors: SSRF, SSTI, CSRF
- A GitHub Action that scans on each pull request

## License

MIT
