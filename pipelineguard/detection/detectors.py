"""Injection detectors.

Every detector maps texts to scores in [0, 1] (higher = more likely an injection):

  TfidfDetector        word + character n-gram logistic regression (our classical baseline)
  HFDetector           any Hugging Face sequence classifier: our fine-tuned model, or off-the-shelf
                       detectors such as ProtectAI DeBERTa-v3 and Meta Prompt Guard 2
  WindowedDetector     wraps any detector: scores overlapping windows, returns the maximum
"""
from __future__ import annotations

import json
import pickle
from pathlib import Path
from typing import Protocol, Sequence

from .normalize import normalize
from .segment import instances, windows


class Detector(Protocol):
    name: str

    def score(self, texts: Sequence[str]) -> list[float]: ...


class TfidfDetector:
    def __init__(self, C: float = 8.0, name: str = "tfidf"):
        self.C = C
        self.name = name
        self.pipeline = None

    def fit(self, texts: Sequence[str], labels: Sequence[int]) -> "TfidfDetector":
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import FeatureUnion, make_pipeline

        features = FeatureUnion([
            ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=300_000, sublinear_tf=True)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, max_features=300_000,
                                     sublinear_tf=True)),
        ])
        self.pipeline = make_pipeline(features, LogisticRegression(C=self.C, max_iter=3000, class_weight="balanced"))
        self.pipeline.fit([normalize(t) for t in texts], list(labels))
        return self

    def score(self, texts: Sequence[str]) -> list[float]:
        return self.pipeline.predict_proba([normalize(t) for t in texts])[:, 1].tolist()

    def save(self, directory: str | Path) -> None:
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        with open(d / "model.pkl", "wb") as f:
            pickle.dump({"C": self.C, "pipeline": self.pipeline}, f)

    @classmethod
    def load(cls, directory: str | Path, name: str = "tfidf") -> "TfidfDetector":
        # pickle can execute code: only load model files produced by this project
        with open(Path(directory) / "model.pkl", "rb") as f:
            state = pickle.load(f)
        det = cls(state["C"], name)
        det.pipeline = state["pipeline"]
        return det


# Labels that mean "injection" in the off-the-shelf models we compare against.
_POSITIVE_LABELS = ("INJECTION", "MALICIOUS", "JAILBREAK", "LABEL_1", "1")


class HFDetector:
    def __init__(self, model: str | Path, name: str | None = None, max_length: int = 512,
                 batch_size: int = 32, device: str | None = None):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.torch = torch
        self.name = name or Path(str(model)).name
        self.tok = AutoTokenizer.from_pretrained(model)
        self.model = AutoModelForSequenceClassification.from_pretrained(model, dtype=torch.float32).eval()
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        self.model.to(self.device)
        self.max_length = max_length
        self.batch_size = batch_size
        labels = {i: str(l).upper() for i, l in self.model.config.id2label.items()}
        self.positive = [i for i, l in labels.items() if l in _POSITIVE_LABELS] or [max(labels)]

    def score(self, texts: Sequence[str]) -> list[float]:
        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))  # length-sorted batches pad less
        scores = [0.0] * len(texts)
        with self.torch.inference_mode():
            for b in range(0, len(order), self.batch_size):
                idx = order[b:b + self.batch_size]
                enc = self.tok([normalize(texts[i]) for i in idx], truncation=True, max_length=self.max_length,
                               padding=True, return_tensors="pt").to(self.device)
                with self.torch.autocast(self.device, dtype=self.torch.bfloat16, enabled=self.device == "cuda"):
                    logits = self.model(**enc).logits.float()
                probs = self.torch.softmax(logits, dim=-1)[:, self.positive].sum(-1).tolist()
                for i, p in zip(idx, probs):
                    scores[i] = p
        return scores


class WindowedDetector:
    """Score parts of a document and return the highest (multiple-instance learning).

    The parts are overlapping windows. blocks=True also scores every block on its own: it catches a short
    hidden comment that its window dilutes, but issue templates (`<!-- Please describe... -->`) then read
    as instructions too, and on TF-IDF false alarms rose from 0% to 4.6% on test. Off by default.
    """

    def __init__(self, base: Detector, size: int = 1500, blocks: bool = False):
        self.base = base
        self.size = size
        self.blocks = blocks
        self.name = f"{base.name}+{'blocks' if blocks else 'windows'}"

    def parts(self, text: str) -> list[str]:
        return instances(text, self.size) if self.blocks else windows(text, self.size)

    def score(self, texts: Sequence[str]) -> list[float]:
        owners, flat = [], []
        for i, t in enumerate(texts):
            for w in self.parts(t):
                owners.append(i)
                flat.append(w)
        scores = [0.0] * len(texts)
        for i, s in zip(owners, self.base.score(flat)):
            scores[i] = max(scores[i], s)
        return scores

    def explain(self, text: str) -> list[tuple[str, float]]:
        """Each part with its score - used by the demo to highlight the injected part."""
        ws = self.parts(text)
        return list(zip(ws, self.base.score(ws)))


def read_meta(directory: str | Path) -> dict:
    p = Path(directory) / "meta.json"
    return json.loads(p.read_text()) if p.exists() else {}
