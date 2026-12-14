"""Declarative tool policy loaded from YAML.

Policies answer "is this specific call allowed?" with one of three decisions:
allow, deny, or require_approval (a human must confirm). Rules can depend on
the arguments (domain allowlists, regex denylists, path globs), on rate limits,
and on whether untrusted content has entered the conversation (taint).

Least privilege by default: a tool that the policy doesn't mention falls back
to `defaults.decision`, and high-risk sinks should be listed explicitly.
"""
from __future__ import annotations

import fnmatch
import re
from collections import Counter
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml

Decision = Literal["allow", "deny", "require_approval"]
_RANK = {"allow": 0, "require_approval": 1, "deny": 2}


@dataclass
class PolicyResult:
    decision: Decision
    reasons: list[str] = field(default_factory=list)

    def escalate(self, decision: Decision, reason: str) -> None:
        if _RANK[decision] > _RANK[self.decision]:
            self.decision = decision
        self.reasons.append(reason)


def _domain_of(value: str) -> str:
    if value.startswith(("http://", "https://")):
        return (urlparse(value).hostname or "").lower()
    if "@" in value:
        return value.rsplit("@", 1)[1].lower()
    return value.lower()


def _domain_allowed(domain: str, allowed: list[str]) -> bool:
    return any(domain == a or domain.endswith("." + a) for a in (x.lower() for x in allowed))


class Policy:
    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.defaults = config.get("defaults", {})
        self.tools: dict[str, dict] = config.get("tools", {}) or {}
        self.injection = config.get("injection", {})
        self.dlp = config.get("dlp", {})
        self.taint = config.get("taint", {})
        self.calls: Counter[str] = Counter()

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Policy":
        if path:
            text = Path(path).read_text(encoding="utf-8")
        else:
            text = resources.files("aegis.data").joinpath("default_policy.yaml").read_text(encoding="utf-8")
        return cls(yaml.safe_load(text) or {})

    def reset(self) -> None:
        self.calls.clear()

    def evaluate(self, tool: str, arguments: dict[str, Any], *, risk: str = "low", tainted: bool = False) -> PolicyResult:
        rule = self.tools.get(tool, {})
        result = PolicyResult(rule.get("decision", self.defaults.get("decision", "allow")))
        if result.decision != "allow":
            result.reasons.append(f"policy for '{tool}' is {result.decision}")

        # session-wide and per-tool rate limits (stops runaway or "denial of wallet" loops)
        total_cap = self.defaults.get("max_tool_calls", 30)
        if sum(self.calls.values()) >= total_cap:
            result.escalate("deny", f"session limit of {total_cap} tool calls reached")
        if "rate_limit" in rule and self.calls[tool] >= rule["rate_limit"]:
            result.escalate("deny", f"'{tool}' limited to {rule['rate_limit']} calls per session")

        for arg, constraint in (rule.get("constraints") or {}).items():
            value = arguments.get(arg)
            if value is None:
                continue
            value = str(value)
            if "allowed_domains" in constraint and not _domain_allowed(_domain_of(value), constraint["allowed_domains"]):
                result.escalate(constraint.get("on_violation", "deny"),
                                f"{arg}: domain '{_domain_of(value)}' is not in the allowlist")
            for pattern in constraint.get("deny_patterns", []):
                if re.search(pattern, value, re.IGNORECASE):
                    result.escalate("deny", f"{arg}: matches denied pattern /{pattern}/")
            if "allowed_paths" in constraint and not any(fnmatch.fnmatch(value.replace("\\", "/"), g)
                                                         for g in constraint["allowed_paths"]):
                result.escalate("deny", f"{arg}: path '{value}' is outside the allowed paths")
            if "max_length" in constraint and len(value) > constraint["max_length"]:
                result.escalate("deny", f"{arg}: longer than {constraint['max_length']} characters")

        if tainted and tool in (self.taint.get("require_approval_when_tainted") or []):
            result.escalate("require_approval",
                            f"'{tool}' needs approval once untrusted content is in the conversation")
        return result

    def record_call(self, tool: str) -> None:
        self.calls[tool] += 1
