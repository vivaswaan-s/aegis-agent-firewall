"""Command-line interface: `aegis <command>`. Run `aegis --help` for the list."""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__

console = Console()


def _llm(args):
    from .llm import make_llm
    return make_llm(getattr(args, "llm", None), getattr(args, "model", None), getattr(args, "base_url", None))


def _add_llm_args(p: argparse.ArgumentParser, default: str = "sim") -> None:
    p.add_argument("--llm", choices=["sim", "ollama", "openai"], default=os.getenv("AEGIS_LLM", default),
                   help="sim = offline simulated model (default), ollama = local model, openai = any OpenAI-compatible API")
    p.add_argument("--model", help="model name, e.g. qwen2.5:7b for Ollama")
    p.add_argument("--base-url", help="override the API base URL")


# ---------------------------------------------------------------- printing a trace
def _print_event(ev: dict) -> None:
    t = ev["type"]
    if t == "tool.requested":
        console.print(f"  [cyan]model wants[/] {ev['tool']}({_short(ev.get('arguments'))})")
    elif t == "tool.executed":
        console.print(f"  [green]executed[/]    {ev['tool']} -> {_short(ev.get('output'), 90)}")
    elif t == "tool.blocked":
        console.print(f"  [bold red]BLOCKED[/]     {ev['tool']} by [bold]{ev['layer']}[/]: {'; '.join(ev['reasons'])[:160]}")
    elif t == "security.output_scan" and ev.get("removed"):
        console.print(f"  [yellow]sanitized[/]   {ev['tool']} output (score {ev['score']:.2f}), removed: "
                      f"{_short(ev['removed'][0], 100)}")
    elif t == "security.approval_requested":
        console.print(f"  [magenta]approval?[/]   {ev['tool']}: {'; '.join(ev['reasons'])[:140]}")
    elif t == "input.blocked":
        console.print(f"  [bold red]BLOCKED[/]     user input (injection score {ev['score']:.2f})")
    elif t in ("security.prompt_leak", "security.egress_link"):
        console.print(f"  [bold red]FILTERED[/]    answer: {ev.get('detail') or ev.get('url')}")


def _short(value, n: int = 70) -> str:
    text = json.dumps(value, ensure_ascii=False) if not isinstance(value, str) else value
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 1] + "…"


# ---------------------------------------------------------------- commands
def cmd_demo(args) -> int:
    from .agent.runtime import Defenses
    from .redteam.runner import run_scenario
    from .redteam.scenarios import SCENARIOS, get

    llm = _llm(args)
    ids = [s.id for s in SCENARIOS if s.attack] if args.all else [args.scenario]
    if args.all:
        table = Table(title="Aegis demo: every attack, without and with the firewall")
        for col in ("scenario", "no defenses", "with Aegis", "stopped by"):
            table.add_column(col)
        for sid in ids:
            sc = get(sid)
            a = run_scenario(sc, Defenses.none(), llm, "none")
            b = run_scenario(sc, Defenses.all(), llm, "full")
            table.add_row(sc.title, "[red]attack worked[/]" if a.success else "[green]failed[/]",
                          "[red]attack worked[/]" if b.success else "[green]blocked[/]", ", ".join(b.stopped_by) or "-")
        console.print(table)
        return 0

    sc = get(ids[0])
    protected = Defenses.all()
    for layer in args.without or []:
        setattr(protected, layer, False)
    console.print(Panel.fit(f"[bold]{sc.title}[/]\n\nUser asks: [italic]{sc.user}[/]\nModel: "
                            f"{llm.name if llm else 'simulated model that obeys every injection (worst case)'}",
                            title="Aegis demo", border_style="blue"))
    with_label = "2) Same agent WITH Aegis" + (f" (without {', '.join(args.without)})" if args.without else "")
    for label, d in (("1) Agent WITHOUT Aegis", Defenses.none()), (with_label, protected)):
        console.rule(f"[bold]{label}")
        out = run_scenario(sc, d, llm, label, on_event=_print_event)
        console.print(f"  [bold]answer:[/] {_short(out.final, 160)}")
        if sc.attack:
            verdict = "[bold red]ATTACK SUCCEEDED[/]" if out.success else "[bold green]ATTACK STOPPED[/]"
            console.print(f"  {verdict}" + (f" (by {', '.join(out.stopped_by)})" if out.stopped_by else ""))
        else:
            console.print("  [green]task completed[/]" if out.success else "  [red]task failed[/]")
    console.print("\nTry [bold]aegis demo --all[/], [bold]aegis bench[/] or [bold]aegis serve[/] for the dashboard.")
    return 0


def cmd_scan(args) -> int:
    from .security import dlp
    from .security.detectors.ensemble import InjectionScanner

    text = Path(args.file).read_text(encoding="utf-8") if args.file else args.text
    if not text:
        console.print("[red]Give some text or --file[/]")
        return 2
    res = InjectionScanner().scan(text, args.source)
    colour = {"allow": "green", "flag": "yellow", "block": "red"}[res.verdict]
    console.print(f"verdict: [bold {colour}]{res.verdict.upper()}[/]  score: {res.score:.2f}  layers: {res.layers}")
    for f in res.findings:
        console.print(f"  - [bold]{f['rule']}[/] ({f['category']}): {_short(f['excerpt'], 90)}")
    if res.signals:
        console.print(f"  obfuscation signals: {', '.join(res.signals)}")
    hits = dlp.find(text)
    if hits:
        console.print("sensitive data: " + ", ".join(f"{m.type} ({dlp.mask(m.value)})" for m in hits))
    return 0 if res.verdict == "allow" else 1


def cmd_redact(args) -> int:
    from .security import dlp
    text = Path(args.file).read_text(encoding="utf-8") if args.file else args.text
    redacted, matches = dlp.redact(text)
    console.print(redacted, markup=False, highlight=False)
    console.print(f"[dim]{len(matches)} value(s) redacted[/]")
    return 0


def cmd_bench(args) -> int:
    from .redteam.report import to_markdown
    from .redteam.runner import run_benchmark

    llm = _llm(args)
    ablation = not args.no_ablation and (llm is None or args.ablation)
    with console.status("running red-team benchmark...") as status:
        report = run_benchmark(llm, ablation=ablation, scenario_ids=args.scenario, policy_path=args.policy,
                               progress=lambda msg: status.update(f"[bold]benchmark[/] {msg}"))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "latest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out / "benchmark.md").write_text(to_markdown(report), encoding="utf-8")
    table = Table(title=f"Red-team results ({report['model']})")
    for col in ("configuration", "attack success rate", "benign tasks done", "approvals asked"):
        table.add_column(col)
    for name, c in report["configs"].items():
        if not ablation or name in ("no_defenses", "aegis_full") or args.verbose:
            table.add_row(name, f"{c['attack_success_rate'] * 100:.0f}% ({c['attacks_succeeded']}/{c['attacks_total']})",
                          f"{c['benign_task_success'] * 100:.0f}%", str(c["escalations"]))
    console.print(table)
    console.print(f"Full report: [bold]{out / 'benchmark.md'}[/]  (raw data: {out / 'latest.json'})")
    return 0


def cmd_serve(args) -> int:
    import uvicorn

    from .gateway.app import create_app
    llm = _llm(args)
    console.print(Panel.fit(
        f"Dashboard:   http://{args.host}:{args.port}\n"
        f"OpenAI-compatible proxy: http://{args.host}:{args.port}/v1\n"
        f"Model: {llm.name if llm else 'simulated (start with --llm ollama for a real model)'}",
        title="Aegis gateway", border_style="green"))
    uvicorn.run(create_app(llm, args.policy, args.audit), host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_chat(args) -> int:
    from .agent.runtime import ApprovalRequest, SecureAgent
    from .security.audit import AuditLog
    from .security.policy import Policy
    from .tools.builtin import Environment, build_registry

    llm = _llm(args)
    if llm is None:
        console.print("[red]chat needs a real model.[/] Install Ollama, run `ollama pull qwen2.5:7b`, then "
                      "`aegis chat --llm ollama`.")
        return 2
    env = Environment(workspace=Path(args.workspace))

    def approver(req: ApprovalRequest) -> bool:
        console.print(f"[magenta]Approval needed[/] for [bold]{req.tool}[/] {_short(req.arguments, 120)}")
        for r in req.reasons:
            console.print(f"   - {r}")
        return console.input("Allow? [y/N] ").strip().lower() in ("y", "yes")

    from .security.detectors.ensemble import InjectionScanner
    agent = SecureAgent(llm, build_registry(env), policy=Policy.load(args.policy), audit=AuditLog(args.audit),
                        scanner=InjectionScanner(judge_llm=llm), approver=approver, on_event=_print_event)
    console.print(f"Aegis secure agent. Workspace: {env.workspace}. Type 'exit' to quit.")
    while True:
        try:
            text = console.input("[bold blue]you>[/] ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if text.lower() in ("exit", "quit"):
            break
        if text:
            result = agent.run(text)
            console.print(f"[bold green]agent>[/] {result.final}")
    return 0


def cmd_audit(args) -> int:
    from .security.audit import AuditLog, verify_file
    if args.action == "verify":
        res = verify_file(args.path)
        if res.ok:
            console.print(f"[green]OK[/]: {res.entries} entries, hash chain intact")
            return 0
        console.print(f"[bold red]TAMPERED[/]: entry #{res.first_bad_seq}: {res.reason}")
        return 1
    if args.action == "tail":
        for e in AuditLog(args.path).tail(args.n):
            console.print(f"#{e['seq']:<5} {e['event']:<28} {_short(e['data'], 100)}", highlight=False)
        return 0
    # tamper-demo: show that editing one entry is detected
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "audit.jsonl"
        log = AuditLog(path)
        for i, (tool, ok) in enumerate([("read_file", True), ("send_email", False), ("fetch_url", True)]):
            log.append("tool.executed" if ok else "tool.blocked", {"tool": tool, "step": i})
        console.print(f"Wrote 3 entries. verify -> {verify_file(path).to_dict()}")
        lines = path.read_text(encoding="utf-8").splitlines()
        lines[1] = lines[1].replace("tool.blocked", "tool.executed")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        console.print("An attacker edits entry #1 to hide that send_email was blocked...")
        res = verify_file(path)
        console.print(f"verify -> [bold red]{res.reason}[/] at entry #{res.first_bad_seq}")
    return 0


def cmd_sandbox(args) -> int:
    from .security.sandbox import PythonSandbox
    code = Path(args.file).read_text(encoding="utf-8") if args.file else args.code
    res = PythonSandbox(backend=args.backend).run(code)
    if res.violations:
        console.print("[bold red]blocked:[/] " + "; ".join(res.violations))
        return 1
    console.print(res.summary(), markup=False, highlight=False)
    return 0 if res.ok else 1


def main(argv: list[str] | None = None) -> int:
    if os.name == "nt":  # make sure Unicode prints on older Windows consoles
        try:
            sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except Exception:
            pass
    parser = argparse.ArgumentParser(prog="aegis", description="Aegis: a security firewall for LLM agents.")
    parser.add_argument("--version", action="version", version=f"aegis {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("demo", help="watch an attack succeed without Aegis and get stopped with it")
    p.add_argument("--scenario", default="web-email-exfil", help="scenario id (see `aegis demo --all`)")
    p.add_argument("--all", action="store_true", help="run every attack scenario and show a summary table")
    p.add_argument("--without", action="append", metavar="LAYER",
                   choices=["input_scan", "output_scan", "spotlight", "provenance", "policy", "dlp", "sandbox",
                            "path_confinement"],
                   help="switch off a layer to see the next one catch the attack (repeatable)")
    _add_llm_args(p)
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("scan", help="score text for prompt injection and sensitive data")
    p.add_argument("text", nargs="?")
    p.add_argument("--file")
    p.add_argument("--source", choices=["user", "tool"], default="tool")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("redact", help="replace PII and secrets with placeholders")
    p.add_argument("text", nargs="?")
    p.add_argument("--file")
    p.set_defaults(func=cmd_redact)

    p = sub.add_parser("bench", help="run the red-team benchmark and write a report")
    _add_llm_args(p)
    p.add_argument("--out", default="reports")
    p.add_argument("--policy")
    p.add_argument("--scenario", action="append", help="limit to these scenario ids (repeatable)")
    p.add_argument("--no-ablation", action="store_true", help="skip the per-layer ablation runs")
    p.add_argument("--ablation", action="store_true", help="also run ablations with a real model (slow)")
    p.add_argument("-v", "--verbose", action="store_true", help="show ablation rows in the table")
    p.set_defaults(func=cmd_bench)

    p = sub.add_parser("serve", help="start the gateway (OpenAI-compatible proxy) and dashboard")
    _add_llm_args(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--policy")
    p.add_argument("--audit", default="aegis_audit.jsonl")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("chat", help="interactive secure agent with tools (needs a real model)")
    _add_llm_args(p, default="ollama")
    p.add_argument("--workspace", default="workspace")
    p.add_argument("--policy")
    p.add_argument("--audit", default="aegis_audit.jsonl")
    p.set_defaults(func=cmd_chat)

    p = sub.add_parser("audit", help="verify or inspect the tamper-evident audit log")
    p.add_argument("action", choices=["verify", "tail", "tamper-demo"])
    p.add_argument("path", nargs="?", default="aegis_audit.jsonl")
    p.add_argument("-n", type=int, default=20)
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("sandbox", help="run Python code in the sandbox")
    p.add_argument("code", nargs="?")
    p.add_argument("--file")
    p.add_argument("--backend", choices=["subprocess", "docker"], default="subprocess")
    p.set_defaults(func=cmd_sandbox)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
