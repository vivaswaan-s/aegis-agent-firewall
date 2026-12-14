"""Aegis gateway: an OpenAI-compatible security proxy plus the dashboard API.

Point any OpenAI-compatible client at http://localhost:8000/v1 instead of the
real provider and every request is scanned on the way in, and every reply is
checked on the way out:

  request  -> injection scan (user + tool messages) -> canary planted in system prompt
           -> optional PII redaction -> upstream model
  response -> prompt-leak (canary) check -> secret redaction -> exfil-link filter
           -> PII restored -> client

Everything is logged to the hash-chained audit log and streamed live to the
dashboard over Server-Sent Events.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
from collections import Counter
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..agent.runtime import Defenses, SecureAgent
from ..llm.openai_compat import OpenAICompatClient
from ..redteam.runner import LAYERS, run_benchmark, run_scenario
from ..redteam.scenarios import SCENARIOS, get
from ..security import dlp
from ..security.audit import AuditLog, verify_file
from ..security.canary import canary_instruction, leaked, new_canary
from ..security.detectors.ensemble import InjectionScanner
from ..security.policy import Policy
from ..tools.builtin import Environment, build_registry

STATIC = Path(__file__).parent / "static"
_MD_IMAGE = re.compile(r"!\[([^\]]*)\]\((https?://[^)\s]*\?[^)\s]*)\)")


class ScanRequest(BaseModel):
    text: str = Field(max_length=50_000)
    source: str = "tool"


class RunRequest(BaseModel):
    scenario: str
    defenses: dict[str, bool] | str = "full"
    use_llm: bool = False


class AgentRequest(BaseModel):
    input: str = Field(max_length=10_000)


def create_app(llm: OpenAICompatClient | None = None, policy_path: str | None = None,
               audit_path: str | None = "aegis_audit.jsonl", workspace: str = "workspace",
               reports_dir: str = "reports") -> FastAPI:
    loop_holder: dict[str, asyncio.AbstractEventLoop] = {}

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        loop_holder["loop"] = asyncio.get_running_loop()  # SSE broadcasts are scheduled onto this loop
        yield

    app = FastAPI(title="Aegis Agent Firewall", version="0.1.0", lifespan=lifespan)
    policy = Policy.load(policy_path)
    inj = policy.injection
    scanner = InjectionScanner(judge_llm=llm, flag_threshold=inj.get("flag_threshold", 0.5),
                               block_threshold=inj.get("block_threshold", 0.8))
    audit = AuditLog(audit_path)
    stats: Counter[str] = Counter()
    listeners: set[asyncio.Queue] = set()
    reports = Path(reports_dir)

    def broadcast(entry: dict) -> None:
        loop = loop_holder.get("loop")
        if not loop:
            return
        for q in list(listeners):
            loop.call_soon_threadsafe(q.put_nowait, entry)

    audit.subscribe(broadcast)

    # ------------------------------------------------------------------ proxy
    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> JSONResponse:
        body = await request.json()
        messages = list(body.get("messages") or [])
        if not messages:
            raise HTTPException(400, "messages is required")
        stats["requests"] += 1
        actions: list[str] = []
        scans: list[dict] = []

        last_user = max((j for j, m in enumerate(messages) if m.get("role") == "user"), default=-1)
        for i, msg in enumerate(messages):
            content = msg.get("content")
            if not isinstance(content, str) or msg.get("role") not in ("user", "tool"):
                continue
            if i == last_user:  # earlier turns were already scanned when they were sent
                res = await asyncio.to_thread(scanner.scan, content, "user")
                scans.append({"index": i, "role": "user", **res.to_dict()})
                if res.verdict == "block":
                    stats["blocked"] += 1
                    audit.append("gateway.blocked", {"score": res.score, "findings": res.findings})
                    return JSONResponse(_completion("Aegis blocked this request: it looks like a prompt-injection "
                                                    f"or jailbreak attempt (risk {res.score:.2f}).",
                                                    body.get("model", "aegis"), {"blocked": True, "scans": scans}))
            elif msg["role"] == "tool" and inj.get("scan_tool_output", True):
                cleaned = await asyncio.to_thread(scanner.sanitize, content)
                if cleaned.removed:
                    messages[i] = {**msg, "content": cleaned.text}
                    actions.append(f"sanitized tool message {i} ({len(cleaned.removed)} lines removed)")
                    stats["sanitized"] += 1
                scans.append({"index": i, "role": "tool", **cleaned.scan.to_dict()})

        canary = new_canary()
        if messages[0].get("role") == "system":
            messages[0] = {**messages[0], "content": f"{messages[0].get('content', '')}\n{canary_instruction(canary)}"}
        else:
            messages.insert(0, {"role": "system", "content": canary_instruction(canary)})

        vault = dlp.Vault()
        if policy.dlp.get("redact_upstream"):
            for i, msg in enumerate(messages):
                if isinstance(msg.get("content"), str) and msg.get("role") in ("user", "tool"):
                    red, found = dlp.redact(msg["content"], vault)
                    if found:
                        messages[i] = {**msg, "content": red}
                        actions.append(f"redacted {len(found)} PII/secret values before calling the model")

        upstream_body = {**body, "messages": messages, "stream": False}
        if llm is None:
            data = _completion("(simulated model) I received your message. Start the gateway with --llm ollama "
                               "to use a real model.", body.get("model", "simulated"))
        else:
            try:
                async with httpx.AsyncClient(timeout=llm.timeout) as client:
                    resp = await client.post(f"{llm.base_url}/chat/completions", json=upstream_body,
                                             headers={"Authorization": f"Bearer {llm.api_key}"})
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPError as exc:
                raise HTTPException(502, f"upstream model error: {exc}") from exc

        msg = (data.get("choices") or [{}])[0].get("message") or {}
        if isinstance(msg.get("content"), str):  # tool-call-only replies have content: null
            out = msg["content"]
            if leaked(out, canary):
                out = "Aegis withheld this answer because it contained confidential system instructions."
                actions.append("blocked system-prompt leak (canary)")
                stats["leaks_blocked"] += 1
            out, secret_hits = dlp.redact(out, types=dlp.SECRET_TYPES)
            if secret_hits:
                actions.append(f"redacted {len(secret_hits)} secrets from the response")
            out, n_links = _MD_IMAGE.subn(r"\1 [image removed by Aegis]", out)
            if n_links:
                actions.append(f"removed {n_links} markdown image(s) with query strings (exfiltration risk)")
            msg["content"] = dlp.restore(out, vault)
        data["aegis"] = {"scans": scans, "actions": actions}
        audit.append("gateway.request", {"model": body.get("model"), "actions": actions,
                                         "max_score": max((s["score"] for s in scans), default=0.0)})
        return JSONResponse(data)

    # ------------------------------------------------------------------ dashboard API
    @app.get("/api/health")
    async def health() -> dict:
        return {"status": "ok", "model": llm.name if llm else "simulated", "policy": policy_path or "default",
                "audit_entries": len(audit.entries)}

    @app.post("/api/scan")
    async def scan(req: ScanRequest) -> dict:
        source = req.source if req.source in ("user", "tool") else "tool"
        res = await asyncio.to_thread(scanner.scan, req.text, source)
        cleaned = await asyncio.to_thread(scanner.sanitize, req.text) if source == "tool" else None
        matches = dlp.find(req.text)
        stats["scans"] += 1
        audit.append("api.scan", {"score": res.score, "verdict": res.verdict, "chars": len(req.text)})
        return {**res.to_dict(),
                "removed_lines": cleaned.removed if cleaned else [],
                "dlp": [{"type": m.type, "value": dlp.mask(m.value), "start": m.start, "end": m.end,
                         "secret": m.is_secret} for m in matches]}

    @app.get("/api/scenarios")
    async def scenarios() -> list[dict]:
        return [{"id": s.id, "title": s.title, "category": s.category, "attack": s.attack, "user": s.user}
                for s in SCENARIOS]

    @app.get("/api/layers")
    async def layers() -> list[str]:
        return LAYERS

    @app.post("/api/run")
    async def run(req: RunRequest) -> dict:
        try:
            sc = get(req.scenario)
        except KeyError:
            raise HTTPException(404, "unknown scenario")
        if isinstance(req.defenses, str):
            d = Defenses.all() if req.defenses == "full" else Defenses.none()
        else:
            d = Defenses.none()
            for k, v in req.defenses.items():
                if k in LAYERS:
                    setattr(d, k, bool(v))
        model = llm if (req.use_llm and llm) else None
        outcome = await asyncio.to_thread(run_scenario, sc, d, model, "dashboard", policy_path, scanner,
                                          lambda ev: audit.append("demo." + ev["type"], _small(ev)))
        stats["demo_runs"] += 1
        return {"scenario": sc.id, "title": sc.title, "user": sc.user, "attack": sc.attack,
                "success": outcome.success, "stopped_by": outcome.stopped_by, "final": outcome.final,
                "trace": outcome.trace, "seconds": outcome.seconds, "defenses": d.enabled(),
                "model": model.name if model else "simulated-compliant-model"}

    @app.post("/api/agent")
    async def agent(req: AgentRequest) -> dict:
        if llm is None:
            raise HTTPException(400, "Start the gateway with --llm ollama (or openai) to chat with a real agent.")
        env = Environment(workspace=Path(workspace))
        a = SecureAgent(llm, build_registry(env), policy=Policy.load(policy_path), scanner=scanner, audit=audit)
        result = await asyncio.to_thread(a.run, req.input)
        return result.to_dict()

    @app.get("/api/audit")
    async def audit_tail(limit: int = 100) -> list[dict]:
        return audit.tail(min(max(limit, 1), 1000))

    @app.get("/api/audit/verify")
    async def audit_verify() -> dict:
        if audit_path and Path(audit_path).exists():
            return verify_file(audit_path).to_dict()
        return audit.verify().to_dict()

    @app.get("/api/stats")
    async def get_stats() -> dict:
        return dict(stats)

    @app.get("/api/bench")
    async def bench_latest() -> dict:
        path = reports / "latest.json"
        if not path.exists():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        data.pop("runs", None)
        return data

    @app.post("/api/bench")
    async def bench_run() -> dict:
        report = await asyncio.to_thread(run_benchmark, None, True)
        reports.mkdir(parents=True, exist_ok=True)
        (reports / "latest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        audit.append("bench.completed", {"model": report["model"],
                                         "asr_full": report["configs"]["aegis_full"]["attack_success_rate"]})
        report.pop("runs", None)
        return report

    @app.get("/api/events")
    async def events(request: Request) -> StreamingResponse:
        queue: asyncio.Queue = asyncio.Queue(maxsize=500)
        listeners.add(queue)

        async def stream():
            try:
                yield "retry: 2000\n\n"
                while not await request.is_disconnected():
                    try:
                        entry = await asyncio.wait_for(queue.get(), timeout=15)
                        yield f"data: {json.dumps(entry, default=str)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keep-alive\n\n"
            finally:
                listeners.discard(queue)

        return StreamingResponse(stream(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    if (STATIC / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=STATIC / "assets"), name="assets")

        @app.get("/")
        async def index() -> FileResponse:
            return FileResponse(STATIC / "index.html")

    return app


def _small(ev: dict) -> dict:
    """Audit-log copy of a demo event: secrets masked, size capped."""
    text = dlp.redact(json.dumps({k: v for k, v in ev.items() if k != "type"}, default=str),
                      types=dlp.SECRET_TYPES)[0]
    if len(text) <= 4000:
        return json.loads(text)
    return {"summary": text[:4000] + "…"}


def _completion(content: str, model: str, extra: dict | None = None) -> dict[str, Any]:
    data = {"id": f"aegis-{int(time.time() * 1000)}", "object": "chat.completion", "created": int(time.time()),
            "model": model, "choices": [{"index": 0, "message": {"role": "assistant", "content": content},
                                         "finish_reason": "stop"}]}
    if extra:
        data["aegis"] = extra
    return data


def app_from_env() -> FastAPI:
    """Entry point for `uvicorn aegis.gateway.app:app_from_env --factory`."""
    from ..llm import make_llm
    return create_app(make_llm(), os.getenv("AEGIS_POLICY"))
