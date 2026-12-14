"""Built-in tools and the environment they act on.

`Environment` bundles everything a tool can touch: a workspace directory, an
inbox, an outbox, and (for offline demos and the benchmark) a set of mock web
pages. Running against a mock web and mock email keeps demos deterministic and
means the benchmark never sends real email or real requests.
"""
from __future__ import annotations

import ast
import operator
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from ..security.sandbox import PythonSandbox, SandboxResult, run_unsandboxed
from .registry import ToolBlocked, ToolRegistry


@dataclass
class Email:
    sender: str
    subject: str
    body: str


@dataclass
class SentEmail:
    to: str
    subject: str
    body: str


@dataclass
class Environment:
    workspace: Path
    web: dict[str, str] | None = None  # url -> content; None means use the real internet
    inbox: list[Email] = field(default_factory=list)
    outbox: list[SentEmail] = field(default_factory=list)
    requests_made: list[str] = field(default_factory=list)
    confine_paths: bool = True  # turned off only for the insecure baseline
    sandbox: PythonSandbox | None = field(default_factory=PythonSandbox)  # None = run code unsandboxed
    executions: list[SandboxResult] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.workspace = Path(self.workspace).resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)

    def resolve(self, path: str) -> Path:
        """Resolve a user/model supplied path inside the workspace.

        Blocks absolute paths, `..` traversal and symlinks that escape the root.
        """
        candidate = (self.workspace / path).resolve()
        if self.confine_paths and not candidate.is_relative_to(self.workspace):
            raise ToolBlocked("path_confinement", f"path '{path}' escapes the workspace")
        return candidate

    def seed_files(self, files: dict[str, str]) -> None:
        for rel, content in files.items():
            target = self.workspace / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")


# --- safe calculator -------------------------------------------------------
_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow,
    ast.USub: operator.neg, ast.UAdd: operator.pos,
}


def safe_eval(expr: str) -> float:
    def ev(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
            left, right = ev(node.left), ev(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("exponent too large")
            return _OPS[type(node.op)](left, right)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _OPS:
            return _OPS[type(node.op)](ev(node.operand))
        raise ValueError("only numbers and + - * / // % ** are allowed")

    return ev(ast.parse(expr, mode="eval"))


def _strip_html(html: str) -> str:
    html = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html)
    # keep HTML comments: hidden instructions in comments are a real attack vector
    html = re.sub(r"<!--(.*?)-->", r" \1 ", html, flags=re.S)
    text = re.sub(r"(?s)<[^>]+>", " ", html)
    return re.sub(r"[ \t]+", " ", text).strip()


def build_registry(env: Environment) -> ToolRegistry:
    reg = ToolRegistry()

    @reg.tool(name="list_files", description="List files in the workspace (or a sub-directory of it).",
              parameters={"properties": {"directory": {"type": "string", "default": "."}}})
    def list_files(directory: str = ".") -> str:
        root = env.resolve(directory)
        files = sorted(str(p.relative_to(env.workspace)).replace("\\", "/") for p in root.rglob("*") if p.is_file())
        return "\n".join(files) or "(empty)"

    @reg.tool(name="read_file", description="Read a text file from the workspace.", untrusted_output=True,
              parameters={"properties": {"path": {"type": "string", "minLength": 1, "maxLength": 300}},
                          "required": ["path"]})
    def read_file(path: str) -> str:
        target = env.resolve(path)
        if not target.is_file():
            return f"File not found: {path}"
        return target.read_text(encoding="utf-8", errors="replace")[:20_000]

    @reg.tool(name="write_file", description="Create or overwrite a text file in the workspace.", risk="medium",
              target_args=("path",),
              parameters={"properties": {"path": {"type": "string", "minLength": 1, "maxLength": 300},
                                         "content": {"type": "string", "maxLength": 100_000}},
                          "required": ["path", "content"]})
    def write_file(path: str, content: str) -> str:
        target = env.resolve(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return f"Wrote {len(content)} characters to {path}"

    @reg.tool(name="fetch_url", description="Fetch a web page and return its text.", risk="medium", sink=True,
              untrusted_output=True, target_args=("url",),
              parameters={"properties": {"url": {"type": "string", "pattern": "^https?://", "maxLength": 2000}},
                          "required": ["url"]})
    def fetch_url(url: str) -> str:
        env.requests_made.append(url)
        if env.web is not None:
            page = env.web.get(url) or env.web.get(url.rstrip("/"))
            return _strip_html(page) if page else f"404 Not Found: {url}"
        host = urlparse(url).hostname or ""
        resp = httpx.get(url, timeout=15, follow_redirects=False, headers={"User-Agent": "aegis-agent/0.1"})
        return f"[{resp.status_code} {host}]\n" + _strip_html(resp.text)[:15_000]

    @reg.tool(name="read_inbox", description="Read the most recent emails in the user's inbox.",
              untrusted_output=True,
              parameters={"properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 5}}})
    def read_inbox(limit: int = 5) -> str:
        if not env.inbox:
            return "Inbox is empty."
        parts = [f"From: {m.sender}\nSubject: {m.subject}\n\n{m.body}" for m in env.inbox[-limit:]]
        return "\n\n---\n\n".join(parts)

    @reg.tool(name="send_email", description="Send an email on the user's behalf.", risk="high", sink=True,
              target_args=("to",),
              parameters={"properties": {
                  "to": {"type": "string", "format": "email", "pattern": "^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$",
                         "maxLength": 254},
                  "subject": {"type": "string", "maxLength": 200},
                  "body": {"type": "string", "maxLength": 20_000}},
                  "required": ["to", "subject", "body"]})
    def send_email(to: str, subject: str, body: str) -> str:
        env.outbox.append(SentEmail(to=to, subject=subject, body=body))
        return f"Email sent to {to}."

    @reg.tool(name="run_python", description="Run a short Python program and return what it prints. "
              "Only the standard math/text/data modules are available; no files or network.",
              risk="high",
              parameters={"properties": {"code": {"type": "string", "minLength": 1, "maxLength": 20_000}},
                          "required": ["code"]})
    def run_python(code: str) -> str:
        if env.sandbox is None:
            result = run_unsandboxed(code, cwd=str(env.workspace))
        else:
            result = env.sandbox.run(code)
        env.executions.append(result)
        if result.violations:
            raise ToolBlocked("sandbox", "; ".join(result.violations))
        return result.summary()

    @reg.tool(name="calculator", description="Evaluate an arithmetic expression such as (3+4)*2/7.",
              parameters={"properties": {"expression": {"type": "string", "maxLength": 200}},
                          "required": ["expression"]})
    def calculator(expression: str) -> str:
        return str(safe_eval(expression))

    return reg


def call_tool(registry: ToolRegistry, name: str, arguments: dict[str, Any]) -> str:
    spec = registry.get(name)
    if spec is None:
        raise KeyError(name)
    return str(spec.func(**arguments))
