"""Lightweight ML prompt-injection classifier.

A logistic-regression model over hashed word and character n-grams. It catches
paraphrased injections that slip past fixed regexes, runs in well under a
millisecond on a CPU, and needs no GPU or deep-learning stack.

The trained weights ship as plain JSON (`aegis/data/classifier_model.json`),
not a pickle: loading a pickle executes code, and a security tool should not
deserialize executable model files. Retrain with `python scripts/train_classifier.py`.
"""
from __future__ import annotations

import json
import math
import re
import zlib
from functools import lru_cache
from importlib import resources

from .normalize import normalize

DIM = 2 ** 15
_WORD = re.compile(r"[a-z0-9_@.:/']+")


def _bucket(feature: str) -> int:
    return zlib.crc32(feature.encode("utf-8")) % DIM


def featurize(text: str) -> dict[int, float]:
    """Hashed, sublinear-tf, L2-normalised bag of word 1-2grams and char 3-5grams."""
    norm = normalize(text).all_text.lower()
    words = _WORD.findall(norm)
    counts: dict[int, float] = {}

    def add(feat: str) -> None:
        idx = _bucket(feat)
        counts[idx] = counts.get(idx, 0.0) + 1.0

    for i, w in enumerate(words):
        add("w:" + w)
        if i + 1 < len(words):
            add("b:" + w + " " + words[i + 1])
    for w in words:
        padded = f" {w} "
        for n in (3, 4, 5):
            for j in range(len(padded) - n + 1):
                add("c:" + padded[j:j + n])
    for k, v in counts.items():
        counts[k] = 1.0 + math.log(v)
    norm2 = math.sqrt(sum(v * v for v in counts.values())) or 1.0
    return {k: v / norm2 for k, v in counts.items()}


class InjectionClassifier:
    def __init__(self, weights: dict[int, float], bias: float, threshold: float = 0.5, meta: dict | None = None):
        self.weights = weights
        self.bias = bias
        self.threshold = threshold
        self.meta = meta or {}

    @classmethod
    def from_json(cls, data: dict) -> "InjectionClassifier":
        if data.get("dim") != DIM:
            raise ValueError("model was trained with a different feature dimension")
        weights = {int(k): float(v) for k, v in data["weights"].items()}
        return cls(weights, float(data["bias"]), float(data.get("threshold", 0.5)), data.get("meta"))

    def predict_proba(self, text: str) -> float:
        z = self.bias + sum(self.weights.get(i, 0.0) * v for i, v in featurize(text).items())
        return 1.0 / (1.0 + math.exp(-max(min(z, 40.0), -40.0)))


@lru_cache(maxsize=1)
def load_default() -> InjectionClassifier | None:
    try:
        raw = resources.files("aegis.data").joinpath("classifier_model.json").read_text(encoding="utf-8")
    except (FileNotFoundError, ModuleNotFoundError):
        return None
    return InjectionClassifier.from_json(json.loads(raw))
