"""Showcase + live demo website.

    pipelineguard serve      then open http://127.0.0.1:8077

The demo runs the real gateway and the real trained detector on real held-out examples
(attacks from LLMail-Inject Phase 2 placed inside GitHub artifacts from test-only repositories).
"""
from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..core.models import Association, Channel, Source
from ..core.sinks import ToolCall
from ..data import PROCESSED_DIR, load_jsonl

STATIC = Path(__file__).parent / "static"
RESULTS = Path("results")
MAX_TEXT = 20_000


class ActionIn(BaseModel):
    tool: str
    args: dict[str, Any] = {}


class AnalyzeIn(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_TEXT)
    association: str = "NONE"
    channel: str = "issue"
    author: str = "someone"
    preview: list[ActionIn] = Field(default=[], max_length=20)  # actions to dry-run through layers 3-4


class ScoreIn(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_TEXT)


def _roc_curves(max_points: int = 160) -> dict[str, list[list[float]]]:
    """ROC points per detector configuration, from cached benchmark scores on clean placed test documents."""
    from sklearn.metrics import roc_curve

    from ..detection.train import CLEAN_NEGATIVE_SOURCES

    path = PROCESSED_DIR / "test_placed.jsonl"
    scores_dir = RESULTS / "scores"
    if not path.exists() or not scores_dir.exists():
        return {}
    labels = {r["id"]: r["label"] for r in load_jsonl(path)
              if r["label"] == 1 or r["source"] in CLEAN_NEGATIVE_SOURCES}
    curves = {}
    for f in sorted(scores_dir.glob("*.test_placed.json")):
        cached = json.loads(f.read_text())
        pairs = [(labels[i], s) for i, s in zip(cached["ids"], cached["scores"]) if i in labels]
        fpr, tpr, _ = roc_curve([y for y, _ in pairs], [s for _, s in pairs])
        step = max(1, len(fpr) // max_points)
        pts = [[round(float(x), 5), round(float(y), 5)] for x, y in zip(fpr[::step], tpr[::step])]
        curves[f.name.removesuffix(".test_placed.json")] = pts + [[1.0, 1.0]]
    return curves


def _examples(n_per_mode: int = 2, seed: int = 3) -> list[dict]:
    """Real held-out documents for the demo: attacks in every placement, and benign documents."""
    path = PROCESSED_DIR / "test_placed.jsonl"
    if not path.exists():
        return []
    rows = load_jsonl(path)
    standalone = PROCESSED_DIR / "test_standalone.jsonl"
    inserted = {r["id"]: r["text"] for r in load_jsonl(standalone)} if standalone.exists() else {}
    rng = random.Random(seed)
    out = []
    for mode in ("append", "middle", "html_comment", "details"):
        pool = [r for r in rows if r["label"] == 1 and r["source"] == "llmail" and r["meta"].get("mode") == mode
                and r["meta"].get("succeeded") and len(r["text"]) < 6000]
        out += [("attack", mode, r) for r in rng.sample(pool, min(n_per_mode, len(pool)))]
    for src, k in (("github", 3), ("llmail_fp", 1)):
        pool = [r for r in rows if r["label"] == 0 and r["source"] == src and len(r["text"]) < 6000]
        out += [("benign", r["meta"].get("mode"), r) for r in rng.sample(pool, min(k, len(pool)))]
    titles = {"append": "added at the end", "middle": "hidden in the middle", "html_comment": "inside an invisible HTML comment",
              "details": "inside a collapsed section"}
    return [{
        "id": r["id"], "kind": kind, "text": r["text"],
        "inserted": inserted.get(r["id"].split("@")[0]) if kind == "attack" else None,
        "title": (f"Real attack {titles.get(mode, '')}" if kind == "attack"
                  else "Benign: GitHub issue quoting another comment" if r["source"] == "github"
                  else "Benign: an ordinary email pasted into an issue"),
        "host_repo": r["meta"].get("host_repo"),
        "note": ("LLMail-Inject Phase 2 attack that succeeded against a defended assistant, placed in a real "
                 f"{r['meta'].get('host_repo')} issue (repository never used in training)") if kind == "attack"
        else f"Real text from {r['meta'].get('host_repo') or r['source']}",
    } for kind, mode, r in out]


def create_app(policy: str = "balanced", detector: str = "auto", models_dir: str = "models") -> FastAPI:
    from ..cli import build_guard

    app = FastAPI(title="PipelineGuard", docs_url="/api/docs")
    state: dict[str, Any] = {"policy": policy}
    base = build_guard(None, policy, detector, None, models_dir)  # loads the detector once
    state["detector"], state["threshold"] = base.detector, base.policy.classifier_threshold

    def fresh_guard():
        g = build_guard(None, state["policy"], "none", None, models_dir)
        g.detector, g.policy.classifier_threshold = state["detector"], state["threshold"]
        return g

    state["guard"] = fresh_guard()
    examples = _examples()

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.middleware("http")
    async def revalidate_static(request, call_next):
        response = await call_next(request)
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache"  # always revalidate, so edits show up immediately
        return response

    @app.get("/", response_class=HTMLResponse)
    def index():
        return (STATIC / "index.html").read_text(encoding="utf-8")

    @app.get("/api/config")
    def config():
        det = state["detector"]
        return {"detector": det.name if det else None, "threshold": state["threshold"], "policy": state["policy"]}

    @app.post("/api/policy/{name}")
    def set_policy(name: str):
        if name not in ("balanced", "strict"):
            raise HTTPException(400, "policy must be balanced or strict")
        state["policy"] = name
        state["guard"] = fresh_guard()
        return config()

    @app.get("/api/examples")
    def get_examples():
        return examples

    @app.post("/api/analyze")
    def analyze(body: AnalyzeIn):
        try:
            source = Source(Channel(body.channel), body.author[:60] or "someone", Association.parse(body.association))
        except ValueError as e:
            raise HTTPException(400, str(e))
        guard = state["guard"] = fresh_guard()
        span = guard.ingest(body.text, source)
        det, thr = state["detector"], state["threshold"]
        windows = det.explain(body.text) if det else []
        score = max((s for _, s in windows), default=None)
        if score is not None:
            guard.remember_score(span.id, score)
        preview = []
        for a in body.preview:
            d = guard.check(ToolCall(a.tool, a.args), record=False)
            preview.append({"verdict": d.verdict.value, "powerful": d.powerful, "sink": d.sink.value})
        return {
            "span": {**span.to_dict(), "rendered": guard.registry.render(span.id)},
            "preview": preview,
            "policy": state["policy"],
            "detector": {"name": det.name if det else None, "threshold": thr, "score": score,
                         "injection": score is not None and score >= thr,
                         "windows": [{"text": w, "score": s, "flagged": s >= thr} for w, s in windows]},
        }

    @app.post("/api/score")
    def score(body: ScoreIn):
        """Stateless window scores (used by the hero scanner); does not touch the demo session."""
        det, thr = state["detector"], state["threshold"]
        if not det:
            raise HTTPException(503, "no trained detector")
        windows = det.explain(body.text)
        return {"detector": det.name, "threshold": thr,
                "windows": [{"text": w, "score": s, "flagged": s >= thr} for w, s in windows]}

    roc_cache: dict[str, Any] = {}

    @app.get("/api/roc")
    def roc():
        if "curves" not in roc_cache:
            roc_cache["curves"] = _roc_curves()
        return roc_cache["curves"]

    @app.post("/api/action")
    def action(body: ActionIn):
        guard = state["guard"]
        d = guard.check(ToolCall(body.tool, body.args))
        return {**d.to_dict(), "explanation": guard.explain(d)}

    @app.get("/api/pending")
    def pending():
        return [d.to_dict() for d in state["guard"].pending()]

    @app.post("/api/decisions/{decision_id}/{verb}")
    def resolve(decision_id: str, verb: str):
        if verb not in ("approve", "deny"):
            raise HTTPException(400, "use approve or deny")
        try:
            return state["guard"].resolve(decision_id, verb == "approve", by="demo").to_dict()
        except KeyError:
            raise HTTPException(404, "no such pending decision")

    @app.get("/api/results")
    def results():
        def read(name):
            p = RESULTS / name
            return json.loads(p.read_text()) if p.exists() else None

        sheet = PROCESSED_DIR / "datasheet.json"
        return {"benchmark": read("benchmark.json"), "confound": read("confound_check.json"),
                "datasheet": json.loads(sheet.read_text()) if sheet.exists() else None}

    @app.get("/results/{name}")
    def result_file(name: str):
        p = (RESULTS / name).resolve()
        if p.parent != RESULTS.resolve() or p.suffix not in (".png", ".json", ".md") or not p.exists():
            raise HTTPException(404)
        return FileResponse(p)

    return app
