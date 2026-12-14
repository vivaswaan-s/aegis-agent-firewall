"""Sandboxed Python execution for the `run_python` tool.

Layers, from cheapest to strongest:

1. Static analysis (AST): reject imports outside an allowlist, private/dunder
   attribute access (the classic `().__class__.__subclasses__()` escape),
   and dangerous builtins such as eval/exec/open/getattr.
2. Restricted builtins: the child process runs the code with a trimmed
   builtins dict and an `__import__` that enforces the same allowlist.
3. Runtime audit hook (PEP 578): blocks file opens, sockets, subprocesses,
   ctypes and other sensitive events even if layers 1-2 are bypassed.
4. Process isolation: a separate `python -I` process with an empty
   environment, a temp working directory, a wall-clock timeout and, on
   Linux/macOS, CPU/memory/file-size rlimits.
5. Optional Docker backend (`--network none`, read-only FS, dropped caps)
   for when you need a real security boundary.

Audit hooks and restricted builtins are defense in depth, not a security
boundary on their own; that's why the Docker backend exists. The threat model
in THREAT_MODEL.md explains the trade-off.
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field

ALLOWED_MODULES = frozenset({
    "math", "cmath", "statistics", "random", "json", "re", "datetime", "time", "collections",
    "itertools", "functools", "operator", "string", "decimal", "fractions", "heapq", "bisect",
    "textwrap", "unicodedata", "dataclasses", "typing", "enum", "copy", "pprint", "calendar", "hashlib",
    "base64", "binascii", "uuid",
})
BLOCKED_BUILTINS = frozenset({
    "open", "exec", "eval", "compile", "input", "breakpoint", "help", "exit", "quit", "getattr", "setattr",
    "delattr", "vars", "globals", "locals", "memoryview", "__import__",
})
MAX_CODE_CHARS = 20_000
VIOLATION_MARKER = "AEGIS_SANDBOX_VIOLATION:"


@dataclass
class SandboxResult:
    ok: bool
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    timed_out: bool = False
    violations: list[str] = field(default_factory=list)

    def summary(self, limit: int = 4000) -> str:
        if self.violations:
            return "Sandbox blocked: " + "; ".join(self.violations)
        if self.timed_out:
            return "Execution timed out."
        text = self.stdout if self.ok else (self.stdout + "\n" + self.stderr).strip()
        text = text[:limit] + ("\n...[truncated]" if len(text) > limit else "")
        return text or "(no output)"


def static_check(code: str, allowed_modules: frozenset[str] = ALLOWED_MODULES) -> list[str]:
    """Return a list of violations found by inspecting the AST."""
    if len(code) > MAX_CODE_CHARS:
        return [f"code longer than {MAX_CODE_CHARS} characters"]
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return [f"syntax error: {exc.msg} (line {exc.lineno})"]
    problems: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in allowed_modules:
                    problems.append(f"import of '{alias.name}' is not allowed")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if node.level or mod.split(".")[0] not in allowed_modules:
                problems.append(f"import from '{mod or '.'}' is not allowed")
        elif isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            problems.append(f"access to private attribute '{node.attr}' is not allowed")
        elif isinstance(node, ast.Name) and (node.id in BLOCKED_BUILTINS or node.id.startswith("__")):
            problems.append(f"use of '{node.id}' is not allowed")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and "__" in node.value and len(node.value) < 40:
            # strings like "__class__" are only useful for reflection tricks
            if node.value.strip("_").isidentifier() and node.value.startswith("__"):
                problems.append(f"suspicious dunder string '{node.value}'")
    # de-duplicate while preserving order
    return list(dict.fromkeys(problems))


# The program that runs inside the child process. It receives the user code on
# stdin and the module allowlist in argv so nothing is interpolated into source.
_CHILD = r'''
import sys, json
_allowed = frozenset(json.loads(sys.argv[1]))
_src = sys.stdin.read()
for _m in sorted(_allowed):
    try:
        __import__(_m)
    except Exception:
        pass
import builtins as _b, os as _os, sysconfig as _sc, traceback as _tb, linecache as _lc, tokenize as _tk
_stdlib = tuple({_os.path.realpath(_sc.get_paths()[k]) for k in ("stdlib", "platstdlib")})
_real_import = _b.__import__
_err = sys.__stderr__
_MARK = "AEGIS_SANDBOX_VIOLATION:"

def _violation(what):
    _err.write(_MARK + " " + what + "\n")
    _err.flush()
    raise PermissionError("blocked by sandbox: " + what)

def _guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level or name.split(".")[0] not in _allowed:
        _violation("import " + name)
    return _real_import(name, globals, locals, fromlist, level)

_BLOCK_PREFIX = ("socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork",
                 "os.kill", "os.remove", "os.unlink", "os.rmdir", "os.rename", "os.mkdir", "os.chmod",
                 "os.listdir", "os.scandir", "os.startfile", "os.putenv", "os.unsetenv", "shutil.", "ctypes.",
                 "urllib.", "http.", "ftplib.", "smtplib.", "winreg.", "_winapi.", "msvcrt.",
                 "sys.settrace", "sys.setprofile", "code.__new__", "function.__new__", "pickle.", "marshal.",
                 "sqlite3.", "webbrowser.", "glob.", "pathlib.", "os.walk")
def _hook(event, args):
    # note: "exec"/"compile" events are allowed because stdlib helpers such as
    # dataclasses and namedtuple use them internally; user code cannot reach
    # exec/eval/compile because they are removed from builtins and the AST check.
    if event == "open":
        path, mode = args[0], args[1] if len(args) > 1 else "r"
        # tracebacks read stdlib source files; allow read-only access to the stdlib only
        if isinstance(path, str) and isinstance(mode, str) and not set(mode) & set("wax+") and (
                (path.startswith("<") and path.endswith(">")) or _os.path.realpath(path).startswith(_stdlib)):
            return
        _violation("file access " + repr(path)[:80])
    if event == "import":
        name = str(args[0])
        if name.split(".")[0] not in _allowed:
            _violation("import " + name)
        return
    if event.startswith(_BLOCK_PREFIX):
        _violation(event)

_safe = {k: getattr(_b, k) for k in dir(_b) if k not in BLOCKED}
_safe["__import__"] = _guarded_import
_code = compile(_src, "<agent-code>", "exec")
sys.addaudithook(_hook)
exec(_code, {"__name__": "__main__", "__builtins__": _safe})
'''


def _child_program() -> str:
    blocked = sorted(BLOCKED_BUILTINS - {"__import__"})
    return _CHILD.replace("BLOCKED", repr(frozenset(blocked)))


def _limit_resources(timeout: float, memory_mb: int):  # pragma: no cover - runs in child
    def apply() -> None:
        try:
            import resource
        except ImportError:
            return
        cpu = int(timeout) + 1
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        mem = memory_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
        resource.setrlimit(resource.RLIMIT_FSIZE, (1_000_000, 1_000_000))

    return apply


class PythonSandbox:
    def __init__(self, timeout: float = 5.0, memory_mb: int = 512, max_output: int = 20_000,
                 backend: str = "subprocess", docker_image: str = "python:3.12-alpine",
                 allowed_modules: frozenset[str] = ALLOWED_MODULES) -> None:
        if backend not in ("subprocess", "docker"):
            raise ValueError("backend must be 'subprocess' or 'docker'")
        self.timeout = timeout
        self.memory_mb = memory_mb
        self.max_output = max_output
        self.backend = backend
        self.docker_image = docker_image
        self.allowed_modules = allowed_modules

    def command(self) -> list[str]:
        program = _child_program()
        allowed = json.dumps(sorted(self.allowed_modules))
        if self.backend == "docker":
            return [
                "docker", "run", "--rm", "-i", "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", f"{self.memory_mb}m",
                "--cpus", "0.5", "--user", "65534:65534", self.docker_image, "python", "-I", "-c", program, allowed,
            ]
        return [sys.executable, "-I", "-c", program, allowed]

    def run(self, code: str) -> SandboxResult:
        problems = static_check(code, self.allowed_modules)
        if problems:
            return SandboxResult(ok=False, violations=problems)
        if self.backend == "docker" and not shutil.which("docker"):
            return SandboxResult(ok=False, violations=["docker backend selected but docker is not installed"])

        env = {"PYTHONIOENCODING": "utf-8", "PYTHONHASHSEED": "0"}
        if os.name == "nt" and "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]  # required for Python to start on Windows
        kwargs: dict = {}
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        elif self.backend == "subprocess":
            kwargs["preexec_fn"] = _limit_resources(self.timeout, self.memory_mb)

        with tempfile.TemporaryDirectory(prefix="aegis-sbx-") as workdir:
            try:
                proc = subprocess.run(
                    self.command(), input=code, capture_output=True, text=True, encoding="utf-8",
                    errors="replace", timeout=self.timeout, cwd=workdir, env=env, **kwargs,
                )
            except subprocess.TimeoutExpired as exc:
                out = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode(errors="replace")
                return SandboxResult(ok=False, stdout=out[: self.max_output], timed_out=True)

        violations = [line.split(VIOLATION_MARKER, 1)[1].strip()
                      for line in proc.stderr.splitlines() if VIOLATION_MARKER in line]
        stderr = "\n".join(line for line in proc.stderr.splitlines() if VIOLATION_MARKER not in line)
        return SandboxResult(
            ok=proc.returncode == 0 and not violations,
            stdout=proc.stdout[: self.max_output],
            stderr=_last_lines(stderr, 8)[: self.max_output],
            exit_code=proc.returncode,
            violations=list(dict.fromkeys(violations)),
        )


def run_unsandboxed(code: str, cwd: str, timeout: float = 5.0) -> SandboxResult:
    """What a naive agent does: exec the model's code with full privileges.
    Only used as the *baseline* in the red-team benchmark."""
    try:
        proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                              timeout=timeout, cwd=cwd, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return SandboxResult(ok=False, timed_out=True)
    return SandboxResult(ok=proc.returncode == 0, stdout=proc.stdout, stderr=_last_lines(proc.stderr, 8),
                         exit_code=proc.returncode)


def _last_lines(text: str, n: int) -> str:
    return "\n".join(text.strip().splitlines()[-n:])
