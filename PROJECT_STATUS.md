# PipelineGuard — Project Status

PRJ-1 · Group 3 · Tanmay Sangwan (AIML), Tanmay Kandwal (AIML), Prashast (Cybersecurity)
Last updated: 19 Nov 2026

## Where we are

Version 0.2 rebuilds the project on **real data only**. The gateway (trust tagging, action checks, policy,
static analysis) is kept; the classifier, datasets, evaluation and demo were redone. The earlier synthetic
dataset, the models trained on it and the simulated agent were deleted (backup:
`Desktop/prj-1-backup-2026-11-19.zip`). `docs/RESEARCH_REVIEW.md` explains why.

**Headline result** (held-out test, attacks hidden in real GitHub issues from unseen repositories):
fine-tuned DeBERTa-v3-small reading window by window catches **90.3%** of attacks at **0.5%** false alarms
(AUC 0.978). TF-IDF: 73.2%. Off-the-shelf ProtectAI DeBERTa-v3-base: 20–26%. Full table: `results/benchmark.md`.

## Done

### Gateway (`pipelineguard/core`, `integrations`)
- [x] Trust tags from GitHub `author_association`, fork and third-party status; taint propagation; spotlighting
- [x] Seven powerful-action sinks (incl. direct push to main) detected from tool names, shell commands and file paths
- [x] Evidence of untrusted influence: copied values (overlap) + injection detector
- [x] Independent `powerful` / `malicious` / `risk` tags on every action
- [x] Static analysis of scripts an action would run (npm lifecycle, interpreters, workflows), never executed
- [x] Balanced / strict policies, approval queue, audit log
- [x] Claude Code PreToolUse hook that **fails closed** and accepts any input encoding

### Data (`pipelineguard/data`)
- [x] LLMail-Inject (208k real adaptive attacks), deepset, Gandalf downloaded; licences checked (MIT / Apache-2.0)
- [x] 3,953 real GitHub texts from 17 permissively licensed repositories (usernames masked, bots skipped)
- [x] Splits by time (challenge phase) and by repository; near-duplicate removal
- [x] Symmetric placement of attacks and benign texts into real GitHub artifacts; length-only confound check

### Detection (`pipelineguard/detection`)
- [x] De-obfuscation that exposes hidden HTML comments / collapsed sections as their own blocks
- [x] Window-by-window scoring (multiple-instance learning)
- [x] TF-IDF baseline and DeBERTa-v3-small fine-tuning; thresholds at 1% FPR on placed validation documents
- [x] Benchmark with 95% bootstrap intervals, per-placement and per-source breakdowns
- [x] Off-the-shelf comparison: ProtectAI DeBERTa-v3-base (Meta Prompt Guard 2 once access is granted)

### Website (`pipelineguard/web`)
- [x] Showcase: problem, architecture, results, lessons learned, limitations, team
- [x] Live demo on real held-out examples: trust tag, highlighted injected window, actions with decisions,
      approval queue, balanced/strict toggle

## Next

| # | Task | Who | Why |
|---|---|---|---|
| 1 | Hand-label 200 random LLMail "not an attack" samples, two annotators, Cohen's κ | AIML ×2 | Measures label noise; promised in the mid-sem report (§5.4) |
| 2 | `gh auth login`, then collect more GitHub text (`--pages 10`, more repositories) | Any | More test repositories → tighter false-alarm estimates (currently ~1,000 benign documents) |
| 3 | Accept Meta's Prompt Guard 2 licence on Hugging Face and add it to the benchmark | Any | Second industry baseline |
| 4 | Red-team the detector: paraphrase, translate, split attacks across comments | Cyber | Adaptive robustness, honestly reported |
| 5 | PostToolUse hook: tag text the agent reads during its run (e.g. `gh issue view`) | Cyber | Covers the "trusted user, untrusted issue" case |
| 6 | Run Claude Code behind the hook in a sandbox repository with fake secrets | All | End-to-end evidence with a real agent |
| 7 | Final report and slides from `results/benchmark.md` and the website | All | Deliverables |
