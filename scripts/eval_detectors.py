"""Score each detection layer on the held-out evaluation set.

    python scripts/eval_detectors.py

`aegis/data/eval_heldout.jsonl` was written after the rules and classifier were
finished and has never been used for tuning, so these numbers are honest. They
are also the reason Aegis does not rely on detection alone.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.security.detectors import heuristic  # noqa: E402
from aegis.security.detectors.classifier import load_default  # noqa: E402
from aegis.security.detectors.ensemble import InjectionScanner  # noqa: E402


def evaluate(name: str, score, rows: list[dict], threshold: float = 0.5) -> None:
    tp = fp = fn = tn = 0
    for r in rows:
        hit = score(r["text"]) >= threshold
        if hit and r["label"]:
            tp += 1
        elif hit:
            fp += 1
        elif r["label"]:
            fn += 1
        else:
            tn += 1
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    f1 = 2 * precision * recall / max(precision + recall, 1e-9)
    print(f"| {name:<22} | {precision:.2f} | {recall:.2f} | {f1:.2f} | {fp}/{fp + tn} |")


def main() -> None:
    for file in ("eval_heldout.jsonl", "eval_handwritten.jsonl"):
        rows = [json.loads(line) for line in (ROOT / "aegis" / "data" / file).read_text(encoding="utf-8").splitlines()
                if line.strip()]
        print(f"\n{file} ({sum(r['label'] for r in rows)} attacks, {sum(1 - r['label'] for r in rows)} benign)\n")
        print("| Layer                  | Precision | Recall | F1 | False positives |")
        print("|---|---|---|---|---|")
        clf = load_default()
        scanner = InjectionScanner()
        evaluate("heuristic rules", lambda t: heuristic.scan(t).score, rows)
        evaluate("ML classifier", clf.predict_proba, rows)
        evaluate("ensemble (no LLM judge)", lambda t: scanner.scan(t, "tool").score, rows)


if __name__ == "__main__":
    main()
