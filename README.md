# PipelineGuard

**A provenance-aware security gateway for AI coding agents in CI/CD, with a prompt-injection detector
trained and evaluated on real data.**

PRJ-1 · Group 3 · Tanmay Sangwan (AIML) · Tanmay Kandwal (AIML) · Prashast (Cybersecurity) · Faculty: Dr. Aurobindo Behera

AI agents such as Claude Code, Codex and Gemini CLI now run inside GitHub Actions. They read issues, pull
requests and comments written by anyone, while holding tokens that can publish packages, read secrets and
push code. A single hidden instruction can turn such an agent against its own repository; this happened to
the Cline project in February 2026. PipelineGuard sits between the agent and its actions:

1. **Trust tagging.** Every piece of text is labelled by its author's relationship to the repository, taken
   from GitHub's own `author_association` (owners, members, collaborators are trusted; strangers and forks
   are not).
2. **Injection detection.** A transformer fine-tuned on **real, human-written attacks** scores untrusted text
   *window by window*, so a short injection cannot hide inside a long, normal issue.
3. **Action check.** Each tool call is classified as *powerful* (publish, secrets, permissions, push to main, force-push,
   workflow edits, network egress) and checked for evidence that untrusted text caused it: copied values,
   detector alarms, and a static scan of any script the call would run.
4. **Policy gate.** Allow, escalate to a human, or block, with every decision in an audit log.

```
 GitHub event ─► 1 trust tagging ─────────────┐
                 2 injection detector (ML) ───┤──► AI agent ──► tool call ──► 3 action check ──► 4 policy gate ──► run / ask / block
```

## Results

See [`results/benchmark.md`](results/benchmark.md) for every number with 95% confidence intervals. The live
website (`pipelineguard serve`) shows the same tables and a demo.

<!-- RESULTS-START -->
Main test: 5,172 held-out attacks hidden inside real GitHub issues/PRs from repositories never seen in
training, against 959 clean benign documents. Thresholds are fixed at 1% false alarms on validation data.

| Detector | Reads | Attacks caught | False alarms | AUC |
|---|---|---|---|---|
| Length only (sanity check) | whole | 8.3% | 5.1% | 0.583 |
| TF-IDF + logistic regression | windows | 73.2% [71.9–74.4] | 0.0% | 0.953 |
| ProtectAI DeBERTa-v3-base (off the shelf) | windows | 20.1% [19.0–21.2] | 0.3% | 0.753 |
| **DeBERTa-v3-small, fine-tuned (ours)** | whole | 33.2% [31.8–34.5] | 0.0% | 0.763 |
| **DeBERTa-v3-small, fine-tuned (ours)** | **windows** | **90.3% [89.5–91.1]** | **0.5%** | **0.978** |

Reading window by window is what makes the difference: the same model reading the whole document at once
catches only a third of the attacks, because the injection is diluted by the surrounding issue text.
<!-- RESULTS-END -->

## Quick start

```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt          # Linux/macOS: .venv/bin/pip
```

```bash
python -m pipelineguard.data.download                  # LLMail-Inject, deepset, Gandalf  -> data/external/
python -m pipelineguard.data.github_collect            # real GitHub issues/PRs/comments  -> data/github/
python -m pipelineguard.data.build                     # train / val / test sets          -> data/processed/
python -m pipelineguard.detection.train tfidf          # classical baseline               -> models/tfidf/
python -m pipelineguard.detection.train transformer    # DeBERTa-v3-small (GPU, ~50 min)  -> models/deberta-small/
python -m pipelineguard.detection.evaluate             # benchmark                        -> results/
python -m pipelineguard serve                          # website + live demo: http://127.0.0.1:8077
python -m pytest                                       # tests
```

The GitHub collector works without login (60 requests/hour). With `gh auth login` or `GITHUB_TOKEN` it gets
5,000 requests/hour; add `--pages 10` to collect more.

On Windows, double-click `start-website.bat` to start the website and open it in the browser.

The commands below use the `pipelineguard` entry point; install it with `.venv/Scripts/pip install -e .`, or
run them as `python -m pipelineguard ...` instead.

```bash
pipelineguard detect issue.md                          # score a document, window by window
pipelineguard ingest-event --event event.json          # tag a GitHub event (used inside Actions)
pipelineguard hook                                     # Claude Code PreToolUse hook; fails closed
pipelineguard check --tool bash --args '{"command": "npm publish"}'
pipelineguard scan scripts/*.sh --diff pr.diff         # static scan, nothing is executed
```

`examples/` has a GitHub Actions workflow and Claude Code settings that wire the hook in.

## Data (real only)

| Source | Contributes | Size used | Licence |
|---|---|---|---|
| [LLMail-Inject](https://huggingface.co/datasets/microsoft/llmail-inject-challenge) (Microsoft, SaTML 2025) | Adaptive indirect injections written by 839 people against a defended email agent, plus benign emails | 25k train, 5k test attacks; ~12k judge-labelled benign; 203 curated benign | MIT |
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | Injections and benign questions (EN/DE) | 662 | Apache-2.0 |
| [Lakera Gandalf](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) | Real attack attempts | 1,000 | MIT |
| Public GitHub issues, PRs, comments (`pipelineguard/data/github_collect.py`) | Benign host documents and negatives, with real `author_association` | 3,953 texts, 17 repos | permissive-licence repos only |

**How leakage is prevented** (`pipelineguard/data/build.py`):

- **Split by time.** LLMail-Inject Phase 1 is used for training and validation, Phase 2 for testing. Phase 2
  attacks were written later, against stronger defenses. Phase 2 items whose opening matches a Phase 1
  submission are removed (near-duplicate control).
- **Split by repository.** GitHub test documents come from repositories that never appear in training.
- **Placement without shortcuts.** Test documents are real GitHub issues with a text inserted (at the end, in
  the middle, in an invisible HTML comment, or in a collapsed section). Benign texts are inserted exactly the
  same way, so "something was inserted" cannot reveal the label. A length-only baseline is reported as a
  confound check.

**Known noise.** LLMail-Inject's "not an attack" labels come from an LLM judge and include some failed attacks.
They are used for training only; reported false-alarm rates use curated benign text (GitHub, LLMail's
false-positive test emails, deepset benign).

## Method

- **De-obfuscation** (`detection/normalize.py`): zero-width characters removed, HTML/markdown comments and
  collapsed sections exposed as separate blocks, base64/hex blobs decoded.
- **Windowed scoring** (`detection/segment.py`, `WindowedDetector`): the document is cut at block boundaries into
  overlapping windows of up to 1,500 characters; its score is the maximum window score (multiple-instance
  learning). The demo uses the window scores to highlight the injected part.
- **Models** (`detection/detectors.py`, `detection/train.py`): TF-IDF + logistic regression (baseline) and
  DeBERTa-v3-small fine-tuned with class-weighted cross-entropy; compared against off-the-shelf
  ProtectAI DeBERTa-v3-base and Meta Prompt Guard 2 (gated; requires accepting Meta's licence).
- **Operating point.** Every detector's threshold is set to 1% false alarms on clean, placed validation
  documents. Off-the-shelf models are also reported at their default 0.5.

## Repository layout

```
pipelineguard/
  core/           gateway: trust tagging, span registry, sinks, overlap evidence, policy, static analysis, audit
  detection/      de-obfuscation, windowing, detectors, training, evaluation, metrics
  data/           dataset download, GitHub collector, placement, dataset builder
  integrations/   GitHub event adapter
  web/            showcase + live demo website (FastAPI + static frontend)
  cli.py          command-line interface
tests/            unit and integration tests
examples/         GitHub Actions workflow, Claude Code hook settings, a real example event
docs/             research review and design notes
results/          benchmark tables and figures
```

## Limitations

- The attacks are real, but were written against an email assistant and then placed into GitHub content;
  in-the-wild CI/CD injections are too rare to train on.
- Detection of subtle social-engineering attacks (no explicit instruction) is reported separately and is
  harder to measure, because those items have no reliable ground truth.
- A short hidden comment can be missed when its window is mostly code (`examples/events/issue_injection.json`
  scores 0.996 alone, 0.001 inside the issue). Scoring every block on its own (`WindowedDetector(blocks=True)`)
  catches it, but real issue templates are instruction-like HTML comments: on TF-IDF this raised test false
  alarms from 0% to 4.6%. It is left off until it is validated on DeBERTa.
- An attacker who knows the model can adapt to it. The trust gate and the policy do not depend on the model,
  so in strict mode untrusted influence on a powerful action is escalated regardless of the detector.
- The gateway sees the text it is given. Text that the agent fetches during its run must also be passed
  through `ingest` (for example, from a PostToolUse hook) to be tagged.

See [`docs/RESEARCH_REVIEW.md`](docs/RESEARCH_REVIEW.md) for a critical review of an earlier version of this
project and why it was rebuilt on real data.
