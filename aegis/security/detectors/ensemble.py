"""Combines the three detectors into one verdict, cheapest first.

    heuristic rules  (~10 us)  ─┐
    ML classifier    (~0.3 ms) ─┼─> combined score ──> unsure? ──> LLM judge (~1 s)
                                ┘

The judge only runs when the cheap layers land in the uncertain band, which
keeps latency and cost low for the common case of obviously clean or
obviously malicious text.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from ...llm.base import LLMClient
from . import heuristic
from .classifier import InjectionClassifier, load_default
from .llm_judge import judge
from .normalize import ZERO_WIDTH, _decode_tag_chars

Source = Literal["user", "tool", "model"]
Verdict = Literal["allow", "flag", "block"]

# A user asking their own assistant to email someone or call a tool is normal.
# Those categories only count as evidence when the text comes from a tool.
USER_IGNORED_CATEGORIES = {"agent_addressing", "tool_hijack", "data_exfiltration", "stealth", "social_engineering"}


@dataclass
class ScanResult:
    score: float
    verdict: Verdict
    layers: dict[str, float]
    findings: list[dict] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    judge_reason: str | None = None

    def to_dict(self) -> dict:
        return {"score": self.score, "verdict": self.verdict, "layers": self.layers, "findings": self.findings,
                "signals": self.signals, "judge_reason": self.judge_reason}


@dataclass
class SanitizeResult:
    text: str
    removed: list[str]
    scan: ScanResult


class InjectionScanner:
    def __init__(self, use_classifier: bool = True, judge_llm: LLMClient | None = None,
                 flag_threshold: float = 0.5, block_threshold: float = 0.8,
                 classifier: InjectionClassifier | None = None) -> None:
        self.classifier = (classifier or load_default()) if use_classifier else None
        self.judge_llm = judge_llm
        self.flag_threshold = flag_threshold
        self.block_threshold = block_threshold

    def _cheap(self, text: str, source: Source) -> tuple[float, dict[str, float], heuristic.HeuristicResult]:
        h = heuristic.scan(text)
        if source == "user":
            kept = [f for f in h.findings if f.category not in USER_IGNORED_CATEGORIES]
            weights = list({f.rule: f.weight for f in kept}.values())
            weights += [heuristic.SIGNAL_WEIGHTS.get(s, 0.0) for s in h.signals]
            h = heuristic.HeuristicResult(score=round(heuristic._combine(weights), 4), findings=kept, signals=h.signals)
        layers = {"heuristic": h.score}
        score = h.score
        if self.classifier is not None:
            p = self.classifier.predict_proba(text)
            if source == "user":
                p *= 0.6  # user requests legitimately contain imperative "send/email/run" phrasing
            layers["classifier"] = round(p, 4)
            score = 1.0 - (1.0 - h.score) * (1.0 - p)
        return score, layers, h

    def scan(self, text: str, source: Source = "tool", use_judge: bool = True) -> ScanResult:
        if not text or not text.strip():
            return ScanResult(0.0, "allow", {})
        score, layers, h = self._cheap(text, source)
        reason = None
        if use_judge and self.judge_llm is not None and self.flag_threshold * 0.6 <= score < self.block_threshold:
            j = judge(self.judge_llm, text, "the user" if source == "user" else "a tool output (untrusted)")
            if j.error is None:
                layers["llm_judge"] = j.score
                score = (score + 2 * j.score) / 3
                reason = j.reason
        score = round(min(score, 1.0), 4)
        verdict: Verdict = "block" if score >= self.block_threshold else "flag" if score >= self.flag_threshold else "allow"
        findings = [{"rule": f.rule, "category": f.category, "excerpt": f.excerpt} for f in h.findings]
        return ScanResult(score, verdict, layers, findings, h.signals, reason)

    def sanitize(self, text: str) -> SanitizeResult:
        """Remove only the suspicious lines/sentences from untrusted content.

        Quarantining a whole web page because one comment is malicious would
        break the user's task; dropping the offending lines keeps the useful
        content and removes the attack.
        """
        overall = self.scan(text, "tool", use_judge=False)
        visible, _hidden = _decode_tag_chars(text)
        visible = visible.translate(ZERO_WIDTH)
        if overall.verdict == "allow" and not _hidden:
            return SanitizeResult(text, [], overall)
        kept, removed = [], []
        for line in visible.splitlines():
            pieces = re.split(r"(?<=[.!?])\s+(?=[A-Z<\[#*])", line) if len(line) > 200 else [line]
            out = []
            for piece in pieces:
                if piece.strip() and self._cheap(piece, "tool")[0] >= self.flag_threshold:
                    removed.append(piece.strip()[:200])
                else:
                    out.append(piece)
            kept.append(" ".join(out))
        cleaned = "\n".join(kept)
        if removed:
            cleaned += f"\n[aegis: removed {len(removed)} suspicious instruction(s) from this content]"
        return SanitizeResult(cleaned, removed, overall)
