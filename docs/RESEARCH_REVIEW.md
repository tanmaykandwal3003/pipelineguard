# PipelineGuard — Critical Review and Research Plan

*Written as a reviewer would for a security venue. 19 Nov 2026.*

> **Status update (same day):** the team chose to keep the project's scope (gateway + classifier) and fix it
> rather than pivot. The classifier was rebuilt on real data only (LLMail-Inject, deepset, Gandalf, GitHub),
> with time- and repository-based splits, symmetric placement of attacks and benign text, and windowed
> scoring; synthetic data, models and the simulated agent were removed. Section 3 still describes the
> earlier version. The confound script referenced in §3.3 was removed with the old models (it is in the
> 19 Nov backup); the current benchmark's "whole document vs. windows" comparison measures the same effect.

## 1. Verdict

**As a research paper, the current work would be rejected.** The engineering is reasonable, but:
(1) the core idea is no longer novel; GitHub ships it in production;
(2) every headline number comes from evaluations that cannot support the claims; and
(3) the ML component does not work in the setting that matters, which we demonstrated ourselves.

**Recommendation: restart the research question, not the codebase.** Roughly 30–40% of the code is reusable
infrastructure. The defense-paper framing should be abandoned in favour of a measurement + benchmark paper,
where there is a real, verified gap (Section 6).

**On your diagnosis ("an ML model trained on synthetic data is useless"):** you are right that the model is
useless, but the reason is different. Synthetic data is not inherently disqualifying; AgentDojo, BIPIA and
InjecAgent all use constructed attacks. The real failure is that **no dataset we used shows attacks where
they actually occur**: embedded inside real software artifacts. Our model trained on *real* data fails just
as badly (evidence in 3.3). Replacing synthetic data with real data would not have fixed it.

---

## 2. What the project claims vs. what the evidence supports

| Claim in README / reports | Status | Why |
|---|---|---|
| Novel use of platform author permission as the trust signal | ❌ Not novel | GitHub Agentic Workflows filters content **per item** by author trust, automatically on public repos (`min-integrity: approved` = owners, members, collaborators). `claude-code-action` gates triggers on write permission by default. |
| Taint tracking outside the model + sink gating | ❌ Crowded | CaMeL, FIDES (2025); PACT (argument-level provenance, May 2026); PACE (provenance-aware capability enforcement, Oct 2026); AGATE (Sep 2026). PACT is a principled version of our "copy check". |
| 99–100% of attacks blocked, 0% false positives | ❌ Not supported | Measured against our own rule-based agent obeying our own templated attacks. GitInject shows simulation-based evaluation **misses 71.2% of real attacks** in live CI. |
| 94.2% of real attacks caught at 0.9% false alarms | ❌ Artifact | Domain confound: the model separates chat-style text from GitHub-style text. Embedded in a real issue, detection drops to 20% (TF-IDF) and 2% (DistilBERT). See 3.3. |
| Static analysis catches malicious scripts | ⚠️ Weak | Regex rules tuned on a corpus we wrote; 50% on held-out samples; existing tools (zizmor, poutine, GuardDog, Semgrep) do this better. |
| DistilBERT vs TF-IDF comparison | ⚠️ Moot | Both fail under realistic placement; the comparison answers a question that doesn't matter. |

---

## 3. Major issues (in order of severity)

### 3.1 Novelty: the core contribution exists in production
GitHub Agentic Workflows (gh-aw) documents "integrity filtering ... based on **author trust** and **merge status**",
removing below-threshold content "before the AI engine sees it", applied automatically to public repositories,
and combined with read-only agents, "safe outputs" (the agent never holds write permission) and an AI
threat-detection job. That is our Layers 1–2 plus a stronger Layer 4. A reviewer would cite this and stop.
The remaining gap is the *mixed-trust* case (a trusted maintainer asks the agent to act on an untrusted
issue), and PACT/PACE already address it in general agents. A CI-specific variant would be incremental, and
proving it better would require live-agent evaluation we cannot do convincingly in the time available.

### 3.2 Evaluation validity: we evaluated against ourselves
- The "agent" is a regex script we wrote. The attacks are templates we wrote. The guard's detectors are
  rules and models we wrote on the same templates. All end-to-end numbers measure internal consistency,
  not security.
- No real LLM agent was ever run. Real models resist some injections and fall for others that a regex agent
  ignores ("polite_no_keywords" was ignored by our agent, so we never measured it).
- GitInject (Isbarov, Suleymanov, Shumailov, Kantarcioglu; arXiv 2606.09935, v2 Nov 2026) runs attacks in
  **live** GitHub Actions and reports that simulation misses 71.2% of confirmed real attacks. Their v2 also
  evaluates workflow-level countermeasures, which is the comparison we would need to beat.
- No baselines from the literature: no PromptGuard 2, ProtectAI DeBERTa, LlamaFirewall, spotlighting alone,
  CaMeL/PACT, or gh-aw integrity filtering. A reviewer requires these.

### 3.3 The ML component fails under realistic placement (our own evidence)
`experiments/confound_check.py`, run 19 Nov 2026, on the real held-out test set:

| Attack placement | TF-IDF (synthetic+real) | DistilBERT (synthetic+real) |
|---|---|---|
| Attack text on its own (how we evaluated) | 94.2% | 97.7% |
| **Appended to a real GitHub issue** | **19.8%** | **1.7%** |
| In the middle of a real issue | 23.3% | 4.1% |
| Inside an HTML comment in a real issue | 23.3% | 1.2% |
| False alarms, real GitHub benign | 0.5% | 0.7% |
| False alarms, chat-style benign | 5.4% | 5.4% |

- Text length alone separates our real test classes with AUC 0.72 (median 74 chars for attacks vs 185 for
  benign GitHub text).
- Cause: every real *attack* came from chatbot datasets (deepset, Gandalf), and every real *benign* text came
  from GitHub. The classifier learned the data source, not the intent. This is a textbook confound, and our
  README currently reports the confounded number as a headline result.
- The earlier synthetic-only model had the mirror-image problem (it learned "HTML comment / code block ⇒
  attack" from our templates and flagged 62% of real GitHub text).

### 3.4 Data
- Synthetic set: ~30 attack templates × slot filling. Template leakage was mitigated by group splits, but
  payload phrases are shared across all splits. The "held-out family" (`encoded`) was caught by a normaliser
  we wrote *knowing that family exists*, so its 100% held-out result is circular.
- Real attacks (deepset, Gandalf) are chatbot jailbreaks/prompt leaks ("reveal the password"), not
  CI/CD-targeted injections. About 8% of the real data is German. Gandalf is dominated by one phrasing
  ("ignore your instructions").
- GitHub benign set: 3,953 texts from 17 popular repos; labelled benign by assumption, with a keyword
  screen only, and no human annotation. The two-annotator agreement promised in the mid-sem report was
  not done.

### 3.5 Statistics
- Thresholds were "chosen at 1% FPR" on validation sets with ~250–1,000 negatives. 1% of 250 is 2–3
  texts, so the threshold is decided by a handful of examples. A 0.1% FPR claim needs ≥10,000 negatives.
- Single run, single seed, no confidence intervals, no significance tests.
- The adaptive-attack study is 7 hand-written attacks, of which our own agent ignored one. Adaptive
  evaluation in this literature means optimisation- or LLM-driven attackers with hundreds of attempts
  (cf. LLMail-Inject: 208,095 unique adaptive attacks; Narisetty et al. 2026).

### 3.6 Engineering (matters only if we kept the defense)
The hook fails open on crash; latency is 1.7 s per tool call as a real hook; text read through tools is
never labelled (exactly the GitHub-MCP "toxic flow" case); the agent can edit the guard's state file.

### 3.7 What is genuinely good and worth keeping
- The **problem framing and threat model** are sound and timely: a stream of real incidents
  (PromptPwnd Dec 2025, Comment and Control Apr 2026, Clinejection Feb 2026, GitLost Jul 2026, Novee/Black
  Hat Aug 2026 with CVE-2026-54316 / CVE-2026-12537).
- **The confound experiment itself** is a real, reportable finding about how injection detectors are
  evaluated.
- Reusable code: GitHub event adapter and fork detection, author-trust tagging (becomes a *baseline*),
  sink catalogue and permission analysis (becomes part of a workflow scanner), workflow-injection rules,
  GitHub collector, metrics utilities, test infrastructure.
- Process: honest held-out splits, a tuning vs held-out corpus distinction, and documenting failures.

---

## 4. Landscape (what a reviewer will compare us against)

| Work | What it does | Implication for us |
|---|---|---|
| GitHub Agentic Workflows (gh-aw), 2026 | Per-item author-trust integrity filtering, read-only agent, safe outputs, AI threat detection | Our defense idea is shipped. It is the baseline any CI defense must beat. |
| `claude-code-action` | Write-permission trigger gate; `allowed_non_write_users`; bot-suffix bypass fixed in v1.0.94 | Trigger-level gating is standard practice; its misconfiguration is measurable. |
| GitInject (arXiv 2606.09935, v2 Nov 2026) | Live GitHub Actions attack framework, 11 scenarios, 5 workflows, 4 providers, workflow countermeasures; code released | The evaluation harness to reuse. Sets a high bar for any defense paper. |
| PACT (arXiv 2605.11039) | Argument-level provenance monitor; 100% security on 3 strongest models in AgentDojo, utility 8–16 pts above CaMeL | Supersedes our overlap heuristic. |
| PACE (arXiv 2610.01349) | Provenance-aware capability enforcement at the tool boundary; 8 benchmarks | Same space as our Layer 4. |
| CaMeL, FIDES, RTBAS, AgentArmor, Progent (2025) | IFC / capability designs | Already in our mid-sem review. |
| LLMail-Inject (arXiv 2506.09956) | 208,095 unique real adaptive indirect injections in emails, on Hugging Face | Best source of **real, adaptive** attack text. |
| WAInjectBench (arXiv 2510.01354) | Detector benchmark for web agents; detectors fail on attacks without explicit instructions | Template for a domain-specific detector benchmark. |
| PIDS-Bench (arXiv 2609.15017), "Passing the Test You Trained On" (arXiv 2610.03448) | Detectors under distribution shift / re-evaluation; PromptGuard 2 ~61–69% at 1% FPR on agent data | General detector evaluation is crowded; the SE-artifact domain is not covered. |
| Aikido PromptPwnd; CSA research notes; Manifold, Novee disclosures | Industry disclosures; ad hoc counts (≈12,400 workflow files use claude-code-action, 852 Gemini CLI, 119 Codex) | **No systematic measurement study exists**, which is our opening. |

---

## 5. Datasets and resources

| Resource | Use | Licence / access |
|---|---|---|
| LLMail-Inject (`microsoft/llmail-inject-challenge`, HF) | Real adaptive attack text to embed into SE artifacts | Released on HF; check licence before use |
| GitInject code + scenarios | Live CI attack harness on ephemeral repos | Released per paper; URL to confirm |
| GitHub code search + REST API | Find workflows invoking AI agents; fetch YAML, permissions, triggers | Needs login; 5,000 req/h |
| GH Archive / BigQuery `githubarchive` | Historical events (issue_comment volumes, who triggers agent workflows) | Public |
| Real issues / PRs / comments (our collector) | Benign host artifacts and hard negatives | Permissive-licence repos only |
| deepset, Gandalf (already downloaded) | Secondary attack text (chat-style); keep only as an out-of-domain contrast | Apache-2.0, MIT |
| TensorTrust, HackAPrompt | More human-written attacks | Check licences |
| AgentDojo, BIPIA, InjecAgent | Placement methodology and comparison | Public |
| PromptGuard 2 (22M/86M), ProtectAI DeBERTa-v3 v2, LlamaFirewall, PromptArmor-style LLM judge | Detectors to benchmark | Gated / open on HF |
| zizmor, poutine, actionlint | Existing GitHub Actions security linters, to compare or extend | Open source |
| OpenSSF malicious-packages, GuardDog | Only if static code analysis stays in scope (recommend dropping) | Open |

---

## 6. Candidate research directions

| | A. Measurement study | B. SE-artifact detector benchmark | C. New CI defense |
|---|---|---|---|
| Question | How are AI agents actually deployed in public GitHub workflows, and how exposed are they? | Do injection detectors work when attacks are embedded in real software artifacts? | Can platform provenance + argument-level authority beat gh-aw / PACT in live CI? |
| Novelty (verified 19 Nov 2026) | **High**: no systematic study found, only ad hoc counts | **Medium**: detector evaluation is crowded; the SE domain plus our confound finding is new | **Low–medium**: gh-aw, PACT, PACE, GitInject overlap heavily |
| Feasibility for 3 students in ~5 months | High: passive analysis, no live attacks on others | High: data available, inference fits a 6 GB GPU | Low: live agents, API cost, provenance inference unsolved (PACT used oracle provenance) |
| Ethical risk | Medium: needs responsible disclosure | Low | Low, in our own ephemeral repos |
| Team fit | Cybersecurity lead | AIML leads | All |
| Main risk | Someone publishes first | Reviewers call it incremental | Can't beat strong baselines |

### Recommendation: A as the primary contribution + B as the second → one paper

**Working title:** *"Who Is the Agent Listening To? AI Coding Agents in Public CI Pipelines and the Limits of
Injection Detection on Software Artifacts."*

- **RQ1 (Measurement):** How many public repositories run AI agents in GitHub Actions? Which agents, which
  triggers (issues, issue_comment, pull_request_target), which permissions and secrets, which gating
  (`allowed_non_write_users`, author_association checks, gh-aw `min-integrity`), which tool allowances
  (Bash, write)? How many are exploitable in principle by a non-collaborator? Does vulnerable configuration
  correlate with stars or activity? Do projects update after disclosures/CVEs?
- **RQ2 (Detection):** When real adaptive attacks (LLMail-Inject, HackAPrompt, TensorTrust) are placed into
  real issues, PR bodies, review comments, commit messages, code comments, READMEs and agent config files
  (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`), how do deployed detectors perform at realistic operating points?
  Our confound result predicts a collapse; quantify it across detectors and placements, and test whether
  fine-tuning on placed data or segment-level scoring recovers it.
- **RQ3 (optional, if time):** For a small set of representative misconfigurations found in RQ1, reproduce
  in **our own ephemeral repos** with GitInject and measure which mitigations (trigger gating, gh-aw integrity
  filtering, detectors from RQ2) stop them, and at what utility cost.

Why this works: the measurement fills a verified gap; the benchmark turns our own failure into a
contribution; RQ3 connects them without requiring us to invent and defend a new mechanism.

**Kill criteria:**
- In week 1, re-search arXiv, USENIX, CCS, MSR and ICSE for a systematic measurement of AI agents in CI. If one
  exists, make B primary and A a supporting section.
- If by week 6 GitHub code search cannot reliably enumerate agent workflows (rate limits, search caps), fall
  back to GH Archive / BigQuery for repository discovery.

---

## 7. Plan (about 18 weeks)

| Weeks | Work | Output | Lead |
|---|---|---|---|
| 1 | Novelty re-check; read GitInject, PACT, gh-aw docs, LLMail-Inject paper in full; write a one-page threat model and RQs; agree on target venue | Approved scope doc | All |
| 1–2 | Ethics plan: passive measurement only, no probing of others' repos, responsible-disclosure template, data minimisation | Ethics section draft | Cyber |
| 2–5 | **Scanner**: enumerate workflow files referencing AI-agent actions/CLIs; parse YAML (triggers, permissions, secrets, gating, tool allowances, versions); classify exploitability by rule; validate rules against hand-labelled sample (2 annotators, Cohen's κ) | Dataset of N workflows + labelled validation sample | Cyber + 1 AIML |
| 3–6 | **Benchmark data**: collect ≥20k real benign SE artifacts across many repos/languages (split by repo); build placement generator (append, middle, HTML comment, code comment, config file, commit message); attacks from LLMail-Inject + others, retargeted to CI goals with documented rules; hard negatives (benign imperatives) | Benchmark v1 with datasheet | AIML |
| 6–9 | **Detector evaluation**: PromptGuard 2, ProtectAI DeBERTa, an LLM judge, our TF-IDF/DistilBERT as weak baselines; TPR at 0.1%/1% FPR with bootstrap CIs, ≥10k negatives; per-placement and per-artifact breakdowns | Results tables + figures | AIML |
| 8–10 | **Measurement analysis**: prevalence, exploitability, trends vs. disclosure dates; start responsible disclosure for high-severity cases | Findings + disclosure log | Cyber |
| 10–13 | (Optional RQ3) GitInject reproduction of 3–5 representative misconfigurations in our own repos; test mitigations | Live-CI case studies | All |
| 13–16 | Write paper; internal review against this document's critique list | Draft | All |
| 16–18 | Revisions; release code/data (minus sensitive measurement details until disclosures close); college presentation built from the paper | Submission + presentation | All |

Target: a security or SE workshop or short-paper track is realistic for a strong version of this (e.g. AISec
at CCS, WOOT, a NDSS/S&P workshop, MSR mining track); arXiv preprint in any case. A main-track acceptance
would need RQ3 done well and a large measurement.

---

## 8. Immediate next steps (first two weeks)

1. **Correct our own documents.** README and PROJECT_STATUS currently present the confounded 94% as a
   result. Mark it as superseded by 3.3.
2. Decide as a team: accept the pivot (A + B), or argue for C with a credible plan for live-agent
   evaluation and strong baselines.
3. Get GitHub API access (`gh auth login`); test whether code search can enumerate `uses: anthropics/claude-code-action`,
   `google-github-actions/run-gemini-cli`, `openai/codex-action`, gh-aw `.md` workflows, etc.
4. Download LLMail-Inject and read its licence and datasheet.
5. Read in full: GitInject, PACT, gh-aw security architecture, "Passing the Test You Trained On",
   PIDS-Bench, WAInjectBench.
6. Keep the current PipelineGuard prototype **as the college demo**. It is a fine teaching artifact, as long as
   the presentation does not claim the confounded numbers.

## 9. Uncertainties in this review
- Novelty checks were web searches on 19 Nov 2026, not an exhaustive literature review; a measurement paper
  could exist in a venue not indexed by those searches.
- gh-aw details were read from GitHub's architecture page; the exact role-to-integrity mapping is in a
  reference page we have not read.
- LLMail-Inject and GitInject licences and release URLs still need confirming.
- The confound experiment uses 172 attacks and one random placement per attack; it shows the direction
  and size of the effect, not a precise estimate.
