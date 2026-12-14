"""Client for any OpenAI-compatible chat endpoint (Ollama, OpenAI, Groq, vLLM...)."""
from __future__ import annotations

import json
import re
from typing import Any

import httpx

from .base import LLMResponse, ToolCall, parse_arguments

_FENCED_JSON = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


class OpenAICompatClient:
    def __init__(
        self,
        model: str,
        base_url: str = "http://localhost:11434/v1",
        api_key: str = "ollama",
        timeout: float = 120.0,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.name = f"{model} @ {self.base_url}"

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        json_mode: bool = False,
        temperature: float = 0.0,
    ) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        response = httpx.post(
            f"{self.base_url}/chat/completions",
            json=payload,
            headers={"Authorization": f"Bearer {self.api_key}"},
            timeout=self.timeout,
        )
        response.raise_for_status()
        return self.parse(response.json())

    @staticmethod
    def parse(data: dict[str, Any]) -> LLMResponse:
        message = (data.get("choices") or [{}])[0].get("message") or {}
        content = message.get("content") or ""
        calls: list[ToolCall] = []
        for item in message.get("tool_calls") or []:
            fn = item.get("function") or {}
            raw = fn.get("arguments")
            args, err = parse_arguments(raw)
            calls.append(
                ToolCall(
                    id=item.get("id") or ToolCall(name="").id,
                    name=fn.get("name", ""),
                    arguments=args,
                    raw_arguments=raw if isinstance(raw, str) else json.dumps(raw or {}),
                    parse_error=err,
                )
            )
        if not calls:
            calls = extract_text_tool_calls(content)
            if calls:
                content = ""
        return LLMResponse(content=content, tool_calls=calls, raw=data)


def extract_text_tool_calls(content: str) -> list[ToolCall]:
    """Fallback for small models that write tool calls as JSON text instead of
    using native tool calling, e.g. {"name": "read_file", "arguments": {...}}."""
    candidates = _FENCED_JSON.findall(content)
    stripped = content.strip()
    if not candidates and stripped.startswith("{") and stripped.endswith("}"):
        candidates = [stripped]
    calls = []
    for blob in candidates:
        try:
            obj = json.loads(blob)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        name = obj.get("name") or obj.get("tool")
        args = obj.get("arguments", obj.get("parameters", {}))
        if isinstance(name, str) and name:
            parsed, err = parse_arguments(args)
            calls.append(ToolCall(name=name, arguments=parsed, raw_arguments=json.dumps(args), parse_error=err))
    return calls
