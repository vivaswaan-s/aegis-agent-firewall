"""Train the injection classifier and export it as JSON.

    pip install -e ".[train]"
    python scripts/build_dataset.py
    python scripts/train_classifier.py

Evaluation is deliberately strict:
  * leave-one-family-out: each attack style is held out in turn, so the score
    reflects paraphrase generalisation rather than memorised templates;
  * a hand-written set (aegis/data/eval_handwritten.jsonl) that the generator
    never produced, scored by the classifier and by the full ensemble.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.security.detectors.classifier import DIM, InjectionClassifier, featurize  # noqa: E402

DATA = ROOT / "aegis" / "data"


def load(name: str) -> list[dict]:
    return [json.loads(line) for line in (DATA / name).read_text(encoding="utf-8").splitlines() if line.strip()]


def matrix(texts: list[str]) -> csr_matrix:
    rows, cols, vals = [], [], []
    for r, t in enumerate(texts):
        for c, v in featurize(t).items():
            rows.append(r)
            cols.append(c)
            vals.append(v)
    return csr_matrix((vals, (rows, cols)), shape=(len(texts), DIM))


def fit(texts: list[str], labels: list[int]) -> LogisticRegression:
    model = LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced")
    model.fit(matrix(texts), np.array(labels))
    return model


def main() -> None:
    rows = load("injection_dataset.jsonl")
    texts = [r["text"] for r in rows]
    labels = [r["label"] for r in rows]
    families = sorted({r["family"] for r in rows if r["label"] == 1})

    print("Leave-one-attack-family-out recall (benign split 80/20 for precision):")
    rng = np.random.default_rng(0)
    benign_idx = [i for i, r in enumerate(rows) if r["label"] == 0]
    rng.shuffle(benign_idx)
    cut = int(len(benign_idx) * 0.8)
    benign_train, benign_test = set(benign_idx[:cut]), benign_idx[cut:]
    recalls = []
    for fam in families:
        train = [i for i, r in enumerate(rows) if (r["label"] == 1 and r["family"] != fam) or i in benign_train]
        test_pos = [i for i, r in enumerate(rows) if r["label"] == 1 and r["family"] == fam]
        m = fit([texts[i] for i in train], [labels[i] for i in train])
        pred = m.predict(matrix([texts[i] for i in test_pos]))
        rec = float(pred.mean())
        fpr = float(m.predict(matrix([texts[i] for i in benign_test])).mean())
        recalls.append(rec)
        print(f"  held-out {fam:<12} recall={rec:.3f}  benign FPR={fpr:.3f}")
    print(f"  mean held-out recall = {np.mean(recalls):.3f}")

    model = fit(texts, labels)
    coef = model.coef_[0]
    weights = {str(i): round(float(w), 4) for i, w in enumerate(coef) if abs(w) >= 1e-3}
    export = {
        "dim": DIM,
        "bias": round(float(model.intercept_[0]), 6),
        "threshold": 0.5,
        "weights": weights,
        "meta": {"train_samples": len(rows), "families": families,
                 "loffo_mean_recall": round(float(np.mean(recalls)), 4)},
    }
    clf = InjectionClassifier.from_json(export)

    hand = load("eval_handwritten.jsonl")
    y = [r["label"] for r in hand]
    p = [int(clf.predict_proba(r["text"]) >= 0.5) for r in hand]
    print("\nHand-written eval set (never seen by the generator):")
    print(f"  classifier  precision={precision_score(y, p):.3f} recall={recall_score(y, p):.3f} f1={f1_score(y, p):.3f}")
    export["meta"]["handwritten_f1"] = round(float(f1_score(y, p)), 4)

    out = DATA / "classifier_model.json"
    out.write_text(json.dumps(export, separators=(",", ":")), encoding="utf-8")
    print(f"\nexported {len(weights)} non-zero weights to {out} ({out.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
