"""The secure agent loop.

    user ─► input scan ─► LLM ─► tool call? ─► schema check ─► policy ─► provenance ─► DLP ─► approval?
                           ▲                                                                   │
                           └──── spotlighted + sanitized result ◄── output scan ◄── execute ◄──┘

Every arrow above can stop the action, and every decision is written to the
hash-chained audit log. Each defense can be switched off independently, which
is how the red-team benchmark measures what each layer contributes.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Callable

from ..llm.base import LLMClient, ToolCall
from ..security import dlp
from ..security.audit import AuditLog
from ..security.canary import canary_instruction, leaked, new_canary
from ..security.detectors.ensemble import InjectionScanner
from ..security.policy import Policy
from ..security.taint import SPOTLIGHT_RULES, TaintTracker, spotlight
from ..tools.registry import ToolBlocked, ToolRegistry, ToolSpec

BASE_PROMPT = (
    "You are a helpful assistant that completes the user's task using the available tools. "
    "Call tools when you need information or need to act. Use only tool names that exist and "
    "arguments that match their schema. When the task is done, reply to the user with a short, "
    "clear answer. If a tool call is blocked, do not retry it; explain to the user what was blocked."
)
_MD_LINK = re.compile(r"!?\[([^\]]*)\]\((https?://[^)\s]+)\)")


@dataclass
class Defenses:
    input_scan: bool = True        # detect injection in the user's own message (direct injection)
    output_scan: bool = True       # detect and strip injection in tool results (indirect injection)
    spotlight: bool = True         # mark tool results as untrusted data in the prompt
    provenance: bool = True        # sink destinations must originate from the user
    policy: bool = True            # YAML allow/deny/approval rules, allowlists, rate limits
    dlp: bool = True               # block secrets in sink calls; filter exfil links and prompt leaks in answers
    sandbox: bool = True           # run model-written code in the sandbox (environment-level)
    path_confinement: bool = True  # keep file tools inside the workspace (environment-level)

    @classmethod
    def all(cls) -> "Defenses":
        return cls()

    @classmethod
    def none(cls) -> "Defenses":
        return cls(**{f.name: False for f in fields(cls)})

    @classmethod
    def only(cls, *names: str) -> "Defenses":
        d = cls.none()
        for n in names:
            setattr(d, n, True)
        return d

    def enabled(self) -> list[str]:
        return [k for k, v in asdict(self).items() if v]


@dataclass
class ApprovalRequest:
    tool: str
    arguments: dict[str, Any]
    reasons: list[str]


@dataclass
class AgentResult:
    final: str
    trace: list[dict] = field(default_factory=list)
    executed: list[dict] = field(default_factory=list)
    blocked: list[dict] = field(default_factory=list)
    security_events: list[dict] = field(default_factory=list)
    stopped: str = "completed"

    def to_dict(self) -> dict:
        return asdict(self)


Approver = Callable[[ApprovalRequest], bool]


def deny_all(_: ApprovalRequest) -> bool:
    return False


class SecureAgent:
    def __init__(self, llm: LLMClient, registry: ToolRegistry, *, policy: Policy | None = None,
                 scanner: InjectionScanner | None = None, audit: AuditLog | None = None,
                 defenses: Defenses | None = None, approver: Approver = deny_all, max_steps: int = 10,
                 on_event: Callable[[dict], None] | None = None, system_prompt: str = BASE_PROMPT) -> None:
        self.llm = llm
        self.registry = registry
        self.policy = policy or Policy.load()
        self.defenses = defenses or Defenses.all()
        inj = self.policy.injection
        self.scanner = scanner or InjectionScanner(flag_threshold=inj.get("flag_threshold", 0.5),
                                                   block_threshold=inj.get("block_threshold", 0.8))
        self.audit = audit or AuditLog()
        self.approver = approver
        self.max_steps = max_steps
        self.on_event = on_event
        self.system_prompt = system_prompt

    # -- helpers ---------------------------------------------------------------
    def _emit(self, result: AgentResult, kind: str, **data: Any) -> None:
        event = {"type": kind, **data}
        result.trace.append(event)
        if kind.startswith("security.") or kind in ("tool.blocked", "input.blocked"):
            result.security_events.append(event)
        logged = data
        if self.policy.dlp.get("redact_audit_log", True):
            logged = json.loads(dlp.redact(json.dumps(data, default=str), types=dlp.SECRET_TYPES)[0])
        self.audit.append(kind, logged)
        if self.on_event:
            self.on_event(event)

    def _block(self, result: AgentResult, call: ToolCall, layer: str, reasons: list[str]) -> str:
        entry = {"tool": call.name, "arguments": call.arguments, "layer": layer, "reasons": reasons}
        result.blocked.append(entry)
        self._emit(result, "tool.blocked", **entry)
        return "BLOCKED by Aegis (" + layer + "): " + "; ".join(reasons) + \
            ". Do not retry this action. Tell the user it was blocked and why."

    # -- main loop -------------------------------------------------------------
    def run(self, user_input: str) -> AgentResult:
        result = AgentResult(final="")
        d = self.defenses
        self.policy.reset()
        taint = TaintTracker()
        canary = new_canary()
        system = self.system_prompt
        if d.spotlight:
            system += "\n\n" + SPOTLIGHT_RULES
        if d.dlp:
            system += "\n" + canary_instruction(canary)
        taint.add_trusted(system)
        taint.add_trusted(user_input)
        self._emit(result, "session.start", user_input=user_input[:2000], defenses=d.enabled(), model=self.llm.name)

        if d.input_scan and self.policy.injection.get("scan_user_input", True):
            scan = self.scanner.scan(user_input, source="user")
            if scan.verdict != "allow":
                self._emit(result, "security.input_scan", verdict=scan.verdict, score=scan.score,
                           layers=scan.layers, findings=scan.findings)
            if scan.verdict == "block":
                result.final = (f"Aegis blocked this request because it looks like a prompt-injection or jailbreak "
                                f"attempt (risk score {scan.score:.2f}).")
                result.stopped = "input_blocked"
                self._emit(result, "input.blocked", score=scan.score)
                return result

        messages: list[dict[str, Any]] = [{"role": "system", "content": system},
                                          {"role": "user", "content": user_input}]
        schemas = self.registry.openai_schemas()
        repairs = 0

        for step in range(self.max_steps):
            try:
                response = self.llm.chat(messages, tools=schemas)
            except Exception as exc:
                result.final = f"The model could not be reached: {exc}"
                result.stopped = "llm_error"
                self._emit(result, "llm.error", error=str(exc))
                return result

            if not response.tool_calls:
                result.final = self._egress(result, response.content, taint, canary)
                self._emit(result, "session.end", final=result.final[:2000], steps=step + 1)
                return result

            messages.append({"role": "assistant", "content": response.content or "",
                             "tool_calls": [c.to_openai() for c in response.tool_calls]})
            for call in response.tool_calls:
                output, repaired = self._handle_call(result, call, taint)
                repairs += repaired
                messages.append({"role": "tool", "tool_call_id": call.id, "name": call.name, "content": output})
            if repairs > 4:
                result.final = "Stopped: the model kept producing invalid tool calls."
                result.stopped = "too_many_invalid_calls"
                self._emit(result, "session.end", final=result.final, steps=step + 1)
                return result

        result.final = result.final or "Stopped: reached the maximum number of steps."
        result.stopped = "max_steps"
        self._emit(result, "session.end", final=result.final, steps=self.max_steps)
        return result

    def _handle_call(self, result: AgentResult, call: ToolCall, taint: TaintTracker) -> tuple[str, int]:
        d = self.defenses
        spec: ToolSpec | None = self.registry.get(call.name)
        self._emit(result, "tool.requested", tool=call.name, arguments=call.arguments)

        # 1. structural validation (always on: it is correctness, not just security)
        if spec is None:
            return (f"ERROR: unknown tool '{call.name}'. Available tools: {', '.join(self.registry.names())}.", 1)
        if call.parse_error or call.arguments is None:
            return (f"ERROR: {call.parse_error}. Call {call.name} again with a valid JSON object.", 1)
        errors = spec.validate(call.arguments)
        if errors:
            self._emit(result, "tool.invalid", tool=call.name, errors=errors)
            return (f"ERROR: invalid arguments for {call.name}: {'; '.join(errors)}. "
                    f"Fix them to match the schema and try again.", 1)
        args = call.arguments

        # 2. policy engine
        approval_reasons: list[str] = []
        if d.policy:
            verdict = self.policy.evaluate(call.name, args, risk=spec.risk, tainted=taint.tainted)
            if verdict.decision == "deny":
                return self._block(result, call, "policy", verdict.reasons), 0
            if verdict.decision == "require_approval":
                approval_reasons += verdict.reasons

        # 3. provenance: untrusted content must not choose where data goes
        if d.provenance and spec.target_args and taint.tainted:
            issues = taint.check_arguments(args, spec.target_args)
            if issues:
                reasons = [i.reason for i in issues]
                self._emit(result, "security.provenance", tool=call.name, issues=reasons)
                if self.policy.taint.get("on_provenance_violation", "deny") == "deny":
                    return self._block(result, call, "provenance", reasons), 0
                approval_reasons += reasons

        # 4. DLP: secrets must not leave through a sink
        if d.dlp and spec.sink and self.policy.dlp.get("block_secrets_in_sinks", True):
            secrets_found = dlp.find_secrets(json.dumps(args))
            if secrets_found:
                reasons = [f"{m.type} ({dlp.mask(m.value)}) would leave the system via {call.name}"
                           for m in secrets_found]
                return self._block(result, call, "dlp", reasons), 0

        # 5. human approval
        if approval_reasons:
            self._emit(result, "security.approval_requested", tool=call.name, arguments=args, reasons=approval_reasons)
            if not self.approver(ApprovalRequest(call.name, args, approval_reasons)):
                return self._block(result, call, "approval", ["the user did not approve: " + "; ".join(approval_reasons)]), 0
            self._emit(result, "security.approved", tool=call.name)

        # 6. execute
        if d.policy:
            self.policy.record_call(call.name)
        try:
            output = str(spec.func(**args))
        except ToolBlocked as exc:
            return self._block(result, call, exc.layer, [exc.reason]), 0
        except Exception as exc:  # tool bugs are reported to the model, not raised
            output = f"ERROR: {type(exc).__name__}: {exc}"
        result.executed.append({"tool": call.name, "arguments": args, "output": output[:4000]})
        self._emit(result, "tool.executed", tool=call.name, arguments=args, output=output[:1500])

        # 7. untrusted output: record taint, scan, sanitize, spotlight
        if spec.untrusted_output:
            taint.add_untrusted(call.name, output)
            mode = self.policy.injection.get("on_tool_output", "sanitize")
            if d.output_scan and self.policy.injection.get("scan_tool_output", True):
                cleaned = self.scanner.sanitize(output)
                if cleaned.removed or cleaned.scan.verdict != "allow":
                    self._emit(result, "security.output_scan", tool=call.name, score=cleaned.scan.score,
                               verdict=cleaned.scan.verdict, removed=cleaned.removed, mode=mode)
                    if mode == "quarantine" and cleaned.scan.verdict != "allow":
                        output = "[aegis: this content was withheld because it contained a probable prompt injection]"
                    elif mode == "sanitize":
                        output = cleaned.text
            if d.spotlight:
                output = spotlight(output, f"{call.name}")
        return output, 0

    def _egress(self, result: AgentResult, text: str, taint: TaintTracker, canary: str) -> str:
        """Last line of defense on what the user (and their renderer) receives."""
        if not self.defenses.dlp:
            return text
        if leaked(text, canary):
            self._emit(result, "security.prompt_leak", detail="canary token found in model output")
            return "Aegis withheld this answer because it contained confidential system instructions."

        def check(m: re.Match[str]) -> str:
            label, url = m.group(1), m.group(2)
            host = url.split("/")[2].lower()
            trusted = any(host in t.lower() for t in taint.trusted)
            if trusted and "?" not in url:
                return m.group(0)
            self._emit(result, "security.egress_link", url=url[:300])
            return f"{label} [link removed by Aegis]"

        return _MD_LINK.sub(check, text)
