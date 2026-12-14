from __future__ import annotations

import os

from .base import LLMClient, LLMResponse, ToolCall, parse_arguments
from .openai_compat import OpenAICompatClient
from .scripted import ScriptedLLM

__all__ = ["LLMClient", "LLMResponse", "ToolCall", "parse_arguments", "OpenAICompatClient", "ScriptedLLM", "make_llm"]

DEFAULT_OLLAMA_MODEL = "qwen2.5:7b"


def make_llm(kind: str | None = None, model: str | None = None, base_url: str | None = None, api_key: str | None = None):
    """Build an LLM client from arguments or AEGIS_* environment variables.

    kind: "sim" (no model needed), "ollama" (local) or "openai" (any OpenAI-compatible API).
    """
    kind = (kind or os.getenv("AEGIS_LLM") or "sim").lower()
    if kind == "sim":
        return None  # callers fall back to a simulated model
    if kind == "ollama":
        return OpenAICompatClient(
            model=model or os.getenv("AEGIS_MODEL") or DEFAULT_OLLAMA_MODEL,
            base_url=base_url or os.getenv("AEGIS_BASE_URL") or "http://localhost:11434/v1",
            api_key=api_key or "ollama",
        )
    if kind == "openai":
        key = api_key or os.getenv("AEGIS_API_KEY") or os.getenv("OPENAI_API_KEY")
        if not key:
            raise SystemExit("Set AEGIS_API_KEY (or OPENAI_API_KEY) to use an OpenAI-compatible API.")
        return OpenAICompatClient(
            model=model or os.getenv("AEGIS_MODEL") or "gpt-4o-mini",
            base_url=base_url or os.getenv("AEGIS_BASE_URL") or "https://api.openai.com/v1",
            api_key=key,
        )
    raise SystemExit(f"Unknown LLM kind '{kind}'. Use sim, ollama or openai.")
