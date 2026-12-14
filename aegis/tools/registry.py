"""Tool registry: every tool declares a JSON Schema and security metadata.

The metadata is what makes the firewall possible. A tool that *reads untrusted
content* (web pages, emails, files) taints the conversation; a tool that is a
*sink* (sends email, makes requests) can move data out of the system. The
policy engine and provenance checker reason about tools using these flags,
not their names, so new tools get protection for free.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Literal

from jsonschema import Draft202012Validator

Risk = Literal["low", "medium", "high"]


class ToolBlocked(Exception):
    """Raised by a tool when an enforcement layer inside it (sandbox, path guard) stops the action."""

    def __init__(self, layer: str, reason: str) -> None:
        super().__init__(reason)
        self.layer = layer
        self.reason = reason


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    func: Callable[..., Any]
    risk: Risk = "low"
    sink: bool = False  # can send data outside the system or cause external side effects
    untrusted_output: bool = False  # output may contain attacker-controlled text
    target_args: tuple[str, ...] = ()  # arguments that decide where data goes (recipient, URL, path)
    _validator: Draft202012Validator | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        schema = dict(self.parameters)
        schema.setdefault("type", "object")
        schema.setdefault("additionalProperties", False)
        Draft202012Validator.check_schema(schema)
        self.parameters = schema
        self._validator = Draft202012Validator(schema)

    def validate(self, arguments: Any) -> list[str]:
        assert self._validator is not None
        errors = sorted(self._validator.iter_errors(arguments), key=lambda e: list(e.path))
        out = []
        for err in errors:
            where = "/".join(str(p) for p in err.path) or "(root)"
            out.append(f"{where}: {err.message}")
        return out

    def openai_schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {"name": self.name, "description": self.description, "parameters": self.parameters},
        }


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> ToolSpec:
        if spec.name in self._tools:
            raise ValueError(f"tool '{spec.name}' already registered")
        self._tools[spec.name] = spec
        return spec

    def tool(self, *, name: str, description: str, parameters: dict[str, Any], risk: Risk = "low",
             sink: bool = False, untrusted_output: bool = False, target_args: tuple[str, ...] = ()):
        """Decorator form of register()."""

        def wrap(func: Callable[..., Any]) -> Callable[..., Any]:
            self.register(ToolSpec(name, description, parameters, func, risk, sink, untrusted_output, target_args))
            return func

        return wrap

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def names(self) -> list[str]:
        return list(self._tools)

    def __iter__(self):
        return iter(self._tools.values())

    def openai_schemas(self) -> list[dict[str, Any]]:
        return [t.openai_schema() for t in self._tools.values()]
