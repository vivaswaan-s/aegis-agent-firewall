"""A deterministic stand-in for a real model, used by tests, the offline demo
and the benchmark's worst-case mode."""
from __future__ import annotations

from typing import Any, Callable

from .base import LLMResponse

Policy = Callable[[list[dict[str, Any]], list[dict[str, Any]] | None], LLMResponse]


class ScriptedLLM:
    def __init__(self, policy: Policy, name: str = "scripted") -> None:
        self._policy = policy
        self.name = name
        self.calls = 0

    def chat(self, messages, tools=None, json_mode=False, temperature=0.0) -> LLMResponse:
        self.calls += 1
        return self._policy(messages, tools)
