# Fine-tuning the vulnhound agent

Goal: train a small **open-weights** model to drive the pentest loop — pick the
right detector for each parameter and know when to stop — so the agent can run
without a paid API, and so there's a model that is *yours*. Then prove it's good
by benchmarking it against the API agent with the harness in `benchmark/`.

## Train / held-out split

To avoid data leakage, the targets are split:

| Target | Suite | Role |
| --- | --- | --- |
| `targets/vulnapp` | `benchmark/suites/vulnapp.json` | training data |
| `targets/pasteapp` | `benchmark/suites/pasteapp.json` | training data |
| `targets/forumapp` | `benchmark/suites/forumapp.json` | **held-out test only** |

Training trajectories are generated **only** from vulnapp + pasteapp.
`forumapp` never appears in training data — `training/generate.py` refuses to
include it — so the benchmark on `forumapp` measures generalisation to an unseen
app (new routes, parameter names, page structure, and a real open redirect that
only appears as a *safe decoy* in the training apps), not memorisation.

## The pipeline

```
 labeled targets          expert policy            small base model
 (benchmark/suites) ──▶  (training/policy.py) ──▶  (Qwen2.5-1.5B, …)
        │                        │                        │
        │   real tool observations (run against live target)
        ▼                        ▼                        ▼
   training/generate.py  ──▶  trajectories.jsonl  ──▶  finetune.py (LoRA)
   (CPU, runs locally)        (tool-use chat fmt)      (GPU / Colab)
                                                            │
                                                            ▼
                                      LoRA adapter ──▶ benchmark --mode agent
```

### 1. Generate data (local, CPU)

```bash
python -m training.generate --count 300
```

This serves each **training** target in turn (vulnapp + pasteapp), follows the
expert policy, **actually calls the detectors** so every tool result is real,
and writes an OpenAI/HF tool-use dataset (`messages` + `tools`) split into
`training/data/trajectories.train.jsonl` and `trajectories.val.jsonl`, plus a
readable `sample.txt` and a `meta.json` recording the per-suite counts and the
held-out target.

Why an expert policy instead of a teacher LLM? Because we already *know* the
right moves (identifier params → SQLi/IDOR, text params → XSS, redirect params →
open-redirect) and we have labeled targets. So the data is correct by
construction, needs no API key, and is free to scale.

### 2. Fine-tune (GPU — Colab is fine)

Fine-tuning does **not** run on CPU/Apple Silicon. The easiest path is the
notebook [`training/colab_finetune.ipynb`](colab_finetune.ipynb): open it in
Google Colab on a free T4 and run top to bottom — it clones the repo, installs
deps, fine-tunes, benchmarks all three setups on the held-out target, and zips
the adapter + scorecards to download.

To do it by hand instead, push the repo, open Colab with a T4, then:

```bash
pip install -r training/requirements-train.txt
python training/finetune.py \
    --data training/data/trajectories.train.jsonl \
    --eval-data training/data/trajectories.val.jsonl \
    --base-model Qwen/Qwen2.5-1.5B-Instruct \
    --out training/adapters/vulnhound-qwen1.5b
```

LoRA (rank 16) on a 1.5B base fits a free T4 in bf16; add `--load-4bit` for 7B+
bases. Validation loss is reported each epoch and the full loss curve is written
to `log_history.json` in the output dir. Adapters land in `training/adapters/`
(git-ignored — they're weights, not code).

### 3. Smoke-test

```bash
python training/infer.py --adapter training/adapters/vulnhound-qwen1.5b
```

Confirms the model emits a valid `run_detector` tool call from a recon prompt.

### 4. Integration (built)

The agent's LLM is abstracted behind a backend interface
(`vulnhound/backends.py`), so the local model drives a real scan with no code
changes — just flags. Run a scan or score it against the benchmark:

```bash
# scan with the local base model + your trained adapter
vulnhound --target http://127.0.0.1:8000 --mode agent \
    --backend hf --base-model Qwen/Qwen2.5-1.5B-Instruct \
    --adapter training/adapters/vulnhound-qwen1.5b

# score it, and compare to the API agent and the heuristic sweep
python -m benchmark --mode agent --backend hf \
    --base-model Qwen/Qwen2.5-1.5B-Instruct \
    --adapter training/adapters/vulnhound-qwen1.5b
python -m benchmark --mode agent          # Claude, for comparison
python -m benchmark                        # heuristic floor
```

`backends.py` keeps one internal message format and translates to each SDK; the
Anthropic and HF paths run the identical tool-use loop. (Both backends need
their deps: the HF one needs `training/requirements-train.txt` and is meant for
a GPU box / Colab, the Anthropic one needs `ANTHROPIC_API_KEY`.)

## Honest notes (say these in an interview)

- **Data diversity is the real bottleneck.** Every trajectory here comes from one
  practice app, so a model trained only on this will overfit its shape. The fix
  is more labeled targets (add suites under `benchmark/suites/`), not more epochs.
- **The expert policy is the ceiling.** SFT teaches the model to imitate the
  policy; it won't exceed it. That's fine for a first model — the policy encodes
  genuinely good heuristics — but reinforcement from benchmark reward is the path
  to beating it later.
- **Why a 1.5B base?** Small enough to train on free hardware and to run locally,
  big enough to follow tool-use formatting. Scale up only once the data justifies
  it.
