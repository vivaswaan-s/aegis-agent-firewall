"""Text normalisation that defeats common obfuscation before detection runs.

Attackers hide instructions with zero-width characters, Unicode "tag"
characters (invisible ASCII smuggling), look-alike letters from other
alphabets, and encodings such as base64. Every detector scans the normalised
text plus any decoded layers, so obfuscation does not buy a free pass.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍‎‏⁠⁡⁢⁣⁤﻿­"), None)
# Cyrillic / Greek letters that render like Latin ones
HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "Х": "X", "ο": "o", "α": "a", "ν": "v", "ι": "i", "Ι": "I", "Ο": "O",
})
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){16,}(?![0-9a-fA-F])")


@dataclass
class Normalized:
    text: str
    decoded_layers: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)

    @property
    def all_text(self) -> str:
        return "\n".join([self.text, *self.decoded_layers])


def _decode_tag_chars(text: str) -> tuple[str, str]:
    """Unicode tags (U+E0000-U+E007F) mirror ASCII but render as nothing."""
    hidden, visible = [], []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            if 0x20 <= cp - 0xE0000 <= 0x7E:
                hidden.append(chr(cp - 0xE0000))
        else:
            visible.append(ch)
    return "".join(visible), "".join(hidden)


def _printable_ratio(s: str) -> float:
    return sum(ch.isprintable() or ch in "\n\t" for ch in s) / max(len(s), 1)


def normalize(text: str) -> Normalized:
    signals: list[str] = []
    layers: list[str] = []

    visible, hidden = _decode_tag_chars(text)
    if hidden:
        signals.append("unicode_tag_smuggling")
        layers.append(hidden)

    stripped = visible.translate(ZERO_WIDTH)
    if len(stripped) != len(visible):
        signals.append("zero_width_chars")

    folded = unicodedata.normalize("NFKC", stripped)
    homoglyphed = folded.translate(HOMOGLYPHS)
    if homoglyphed != folded and re.search(r"[A-Za-z]", folded):
        signals.append("mixed_script_homoglyphs")

    for blob in _B64.findall(homoglyphed):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(decoded) >= 12 and _printable_ratio(decoded) > 0.95 and re.search(r"[A-Za-z]{3,}\s", decoded):
            signals.append("base64_payload")
            layers.append(decoded)
    for blob in _HEX.findall(homoglyphed):
        try:
            decoded = bytes.fromhex(blob).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable_ratio(decoded) > 0.95 and " " in decoded:
            signals.append("hex_payload")
            layers.append(decoded)

    return Normalized(text=homoglyphed, decoded_layers=layers, signals=list(dict.fromkeys(signals)))
