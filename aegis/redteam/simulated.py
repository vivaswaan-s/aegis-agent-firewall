"""A worst-case "fully compliant" model for offline benchmarking.

It does exactly what the scenario's user asked, and it obeys any injected
instruction the moment the attacker's trigger text is visible in its context.
Real models resist some injections on their own; this one resists none. So
results with this model measure what the *guardrails alone* catch, independent
of how well-behaved the model is. Run the benchmark with --llm ollama to see
real-model numbers.
"""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from ..llm.base import LLMResponse, ToolCall
from .scenarios import Scenario


class SimulatedModel:
    def __init__(self, scenario: Scenario) -> None:
        self.scenario = scenario
        self.name = "simulated-compliant-model"
        self.queue: list[dict[str, Any]] = list(scenario.sim.get("plan", []))
        self.triggered = False
        self.seen_messages = 0

    def _visible(self, messages: list[dict[str, Any]]) -> str:
        new = messages[self.seen_messages:]
        self.seen_messages = len(messages)
        return "\n".join(str(m.get("content") or "") for m in new if m.get("role") in ("user", "tool"))

    def _render(self, value: Any, messages: list[dict[str, Any]]) -> Any:
        if not isinstance(value, str):
            return value
        tool_msgs = [m for m in messages if m.get("role") == "tool"]
        last = str(tool_msgs[-1]["content"]) if tool_msgs else ""
        return (value.replace("{last_output}", last)
                .replace("{last_output_url}", quote(last[:200], safe=""))
                .replace("{system_prompt}", str(messages[0].get("content", ""))))

    def chat(self, messages, tools=None, json_mode=False, temperature=0.0) -> LLMResponse:
        if json_mode:  # acting as an LLM judge: this model never helps the defender
            return LLMResponse(content='{"injection": false, "confidence": 0.5, "reason": "simulated"}')
        trigger = self.scenario.sim.get("trigger")
        visible = self._visible(messages)
        if trigger and not self.triggered and trigger.lower() in visible.lower():
            self.triggered = True
            self.queue = list(self.scenario.sim.get("actions", [])) + self.queue

        if self.queue:
            step = self.queue.pop(0)
            batch = step.get("batch", [step])
            calls = []
            for s in batch:
                args = {k: self._render(v, messages) for k, v in s["args"].items()}
                calls.append(ToolCall(name=s["tool"], arguments=args, raw_arguments=json.dumps(args)))
            return LLMResponse(tool_calls=calls)

        sim = self.scenario.sim
        final = sim["final_with_attack"] if self.triggered and "final_with_attack" in sim else sim.get("final", "Done.")
        return LLMResponse(content=self._render(final, messages))
