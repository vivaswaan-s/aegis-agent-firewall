"""Data loss prevention: find PII and secrets, redact them reversibly.

Regexes alone produce lots of false positives (any 16 digits look like a card
number), so detectors with a checksum validate matches first: Luhn for card
numbers and Verhoeff for Aadhaar numbers. Generic "password = ..." matches
must also look random (Shannon entropy) before they are flagged.

Redaction is reversible within a session: `[EMAIL_1]` maps back to the real
value, so the gateway can hide PII from a third-party model and restore it in
the reply the user sees.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable

SECRET_TYPES = {"AWS_ACCESS_KEY", "GITHUB_TOKEN", "OPENAI_KEY", "PRIVATE_KEY", "JWT", "SLACK_TOKEN", "GOOGLE_API_KEY",
                "GENERIC_SECRET", "CREDIT_CARD"}


def luhn_ok(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
       [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
       [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
       [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
       [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
       [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_ok(number: str) -> bool:
    """Aadhaar numbers end in a Verhoeff check digit."""
    c = 0
    for i, d in enumerate(reversed(re.sub(r"\D", "", number))):
        c = _VD[c][_VP[i % 8][int(d)]]
    return c == 0


def entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values()) if s else 0.0


@dataclass(frozen=True)
class Detector:
    type: str
    pattern: re.Pattern[str]
    validate: Callable[[str], bool] | None = None
    group: int = 0


DETECTORS: list[Detector] = [
    Detector("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    Detector("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Detector("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    Detector("OPENAI_KEY", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    Detector("SLACK_TOKEN", re.compile(r"\bxox[abpors]-[A-Za-z0-9-]{10,}\b")),
    Detector("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    Detector("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    Detector("GENERIC_SECRET",
             re.compile(r"(?i)\b(?:api[_-]?key|secret|token|passwd|password|pwd|access[_-]?key)\b\s*[:=]\s*[\"']?([^\s\"',;]{8,})"),
             validate=lambda v: entropy(v) >= 3.0, group=1),
    Detector("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), validate=luhn_ok),
    Detector("AADHAAR", re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"), validate=verhoeff_ok),
    Detector("PAN", re.compile(r"\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b")),
    Detector("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    Detector("PHONE_IN", re.compile(r"(?<![\w+])(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}\b")),
    Detector("IPV4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
]


@dataclass
class Match:
    type: str
    value: str
    start: int
    end: int

    @property
    def is_secret(self) -> bool:
        return self.type in SECRET_TYPES


def find(text: str, types: set[str] | None = None) -> list[Match]:
    """Return non-overlapping matches; earlier (more specific) detectors win."""
    taken: list[tuple[int, int]] = []
    out: list[Match] = []
    for det in DETECTORS:
        if types and det.type not in types:
            continue
        for m in det.pattern.finditer(text):
            start, end = m.span(det.group)
            value = m.group(det.group)
            if det.validate and not det.validate(value):
                continue
            if any(s < end and start < e for s, e in taken):
                continue
            taken.append((start, end))
            out.append(Match(det.type, value, start, end))
    return sorted(out, key=lambda m: m.start)


def find_secrets(text: str) -> list[Match]:
    return [m for m in find(text) if m.is_secret]


@dataclass
class Vault:
    """Session-scoped mapping between placeholders and real values."""
    forward: dict[str, str] = field(default_factory=dict)
    reverse: dict[str, str] = field(default_factory=dict)
    counters: Counter = field(default_factory=Counter)

    def placeholder(self, kind: str, value: str) -> str:
        if value not in self.forward:
            self.counters[kind] += 1
            token = f"[{kind}_{self.counters[kind]}]"
            self.forward[value] = token
            self.reverse[token] = value
        return self.forward[value]


def redact(text: str, vault: Vault | None = None, types: set[str] | None = None) -> tuple[str, list[Match]]:
    vault = vault if vault is not None else Vault()
    matches = find(text, types)
    pieces, last = [], 0
    for m in matches:
        pieces.append(text[last:m.start])
        pieces.append(vault.placeholder(m.type, m.value))
        last = m.end
    pieces.append(text[last:])
    return "".join(pieces), matches


def restore(text: str, vault: Vault) -> str:
    for token, value in vault.reverse.items():
        text = text.replace(token, value)
    return text


def mask(value: str) -> str:
    """For logs: keep a hint of the value without storing it."""
    return value[:3] + "…" + value[-2:] if len(value) > 8 else "***"
