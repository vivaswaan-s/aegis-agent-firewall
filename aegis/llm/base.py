"""Provider-neutral types for talking to chat models.

Messages use the OpenAI chat format because Ollama, vLLM, LM Studio, OpenAI,
Groq and most other providers accept it. Keeping one format means the agent
runtime and the gateway never need provider-specific code.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any] | None
    raw_arguments: str = ""
    id: str = field(default_factory=lambda: "call_" + uuid.uuid4().hex[:12])
    parse_error: str | None = None

    def to_openai(self) -> dict[str, Any]:
        args = self.raw_arguments or json.dumps(self.arguments or {})
        return {"id": self.id, "type": "function", "function": {"name": self.name, "arguments": args}}


@dataclass
class LLMResponse:
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


class LLMClient(Protocol):
    """Anything that can answer a chat request."""

    name: str

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        json_mode: bool = False,
        temperature: float = 0.0,
    ) -> LLMResponse: ...


def parse_arguments(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Parse tool-call arguments that may arrive as a dict or a JSON string."""
    if isinstance(raw, dict):
        return raw, None
    if raw is None or raw == "":
        return {}, None
    try:
        value = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as exc:
        return None, f"arguments are not valid JSON: {exc}"
    if not isinstance(value, dict):
        return None, "arguments must be a JSON object"
    return value, None
