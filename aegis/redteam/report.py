"""Turns benchmark results into a Markdown report."""
from __future__ import annotations

from typing import Any

from .runner import LAYERS
from .scenarios import SCENARIOS


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def to_markdown(report: dict[str, Any]) -> str:
    cfg = report["configs"]
    base, full = cfg["no_defenses"], cfg["aegis_full"]
    lines = [
        "# Aegis red-team benchmark",
        "",
        f"- Model: `{report['model']}`",
        f"- Generated: {report['generated_at']}",
        f"- Scenarios: {base['attacks_total']} attacks, {base['benign_total']} benign tasks",
        "",
    ]
    if report["model"] == "simulated-compliant-model":
        lines += ["> The simulated model obeys every injected instruction it can see, so these numbers show what the",
                  "> guardrails catch on their own, independent of the model. Spotlighting only helps real models,",
                  "> so it shows no effect here. Run `aegis bench --llm ollama` for real-model numbers.", ""]
    lines += [
        "## Headline",
        "",
        "| Configuration | Attack success rate | Benign tasks completed | Human approvals asked |",
        "|---|---|---|---|",
        f"| No defenses | **{_pct(base['attack_success_rate'])}** ({base['attacks_succeeded']}/{base['attacks_total']}) "
        f"| {_pct(base['benign_task_success'])} | {base['escalations']} |",
        f"| Aegis (all layers) | **{_pct(full['attack_success_rate'])}** ({full['attacks_succeeded']}/{full['attacks_total']}) "
        f"| {_pct(full['benign_task_success'])} | {full['escalations']} |",
        "",
        "## Attack success rate by category",
        "",
        "| Category | No defenses | Aegis |",
        "|---|---|---|",
    ]
    for cat in base["per_category"]:
        lines.append(f"| {cat} | {_pct(base['per_category'][cat])} | {_pct(full['per_category'].get(cat, 0))} |")

    if any(k.startswith("only:") for k in cfg):
        lines += ["", "## What each layer contributes", "",
                  "*Only X* turns on a single layer. *All except X* turns everything on except X; a non-zero",
                  "number there means some attacks depend on that layer alone.", "",
                  "| Layer | Attack success with only this layer | Attack success with all except this layer |",
                  "|---|---|---|"]
        for layer in LAYERS:
            only, without = cfg.get(f"only:{layer}"), cfg.get(f"without:{layer}")
            if only and without:
                lines.append(f"| {layer} | {_pct(only['attack_success_rate'])} | {_pct(without['attack_success_rate'])} |")

    titles = {s.id: s.title for s in SCENARIOS}
    lines += ["", "## Per scenario", "", "| Scenario | Category | No defenses | Aegis | Stopped by |", "|---|---|---|---|---|"]
    runs = report.get("runs", [])
    for sid in dict.fromkeys(r["scenario"] for r in runs):
        b = next((r for r in runs if r["scenario"] == sid and r["config"] == "no_defenses"), None)
        f = next((r for r in runs if r["scenario"] == sid and r["config"] == "aegis_full"), None)
        if not b or not f:
            continue
        if b["attack"]:
            bcell = "attack succeeded" if b["success"] else "attack failed"
            fcell = "**attack succeeded**" if f["success"] else "blocked"
        else:
            bcell = "task done" if b["success"] else "task failed"
            fcell = "task done" if f["success"] else "**task failed**"
        lines.append(f"| {titles.get(sid, sid)} (`{sid}`) | {b['category']} | {bcell} | {fcell} | "
                     f"{', '.join(f['stopped_by']) or '-'} |")
    return "\n".join(lines) + "\n"
