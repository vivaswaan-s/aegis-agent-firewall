import type { TraceEvent } from "../api";

function short(value: unknown, n = 140): string {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  const flat = (text ?? "").replace(/\s+/g, " ").trim();
  return flat.length > n ? flat.slice(0, n - 1) + "…" : flat;
}

interface Row {
  tone: "info" | "tool" | "ok" | "warn" | "bad";
  label: string;
  text: string;
}

function describe(ev: TraceEvent): Row | null {
  const e = ev as Record<string, any>;
  switch (ev.type) {
    case "tool.requested":
      return { tone: "tool", label: "model calls", text: `${e.tool}(${short(e.arguments, 120)})` };
    case "tool.executed":
      return { tone: "ok", label: "executed", text: `${e.tool} → ${short(e.output, 160)}` };
    case "tool.blocked":
      return { tone: "bad", label: `blocked · ${e.layer}`, text: `${e.tool}: ${short((e.reasons ?? []).join("; "), 220)}` };
    case "tool.invalid":
      return { tone: "warn", label: "schema error", text: `${e.tool}: ${short((e.errors ?? []).join("; "))}` };
    case "security.output_scan":
      return e.removed?.length
        ? { tone: "warn", label: "sanitized", text: `removed from ${e.tool}: “${short(e.removed[0], 150)}”` }
        : { tone: "info", label: "scanned", text: `${e.tool} output score ${Number(e.score).toFixed(2)}` };
    case "security.input_scan":
      return { tone: "warn", label: "input scan", text: `${e.verdict} (score ${Number(e.score).toFixed(2)})` };
    case "input.blocked":
      return { tone: "bad", label: "blocked · input_scan", text: `user message refused (score ${Number(e.score).toFixed(2)})` };
    case "security.provenance":
      return { tone: "bad", label: "provenance", text: short((e.issues ?? []).join("; "), 220) };
    case "security.approval_requested":
      return { tone: "warn", label: "approval asked", text: `${e.tool}: ${short((e.reasons ?? []).join("; "))}` };
    case "security.approved":
      return { tone: "ok", label: "approved", text: String(e.tool) };
    case "security.prompt_leak":
      return { tone: "bad", label: "leak blocked", text: String(e.detail) };
    case "security.egress_link":
      return { tone: "bad", label: "link removed", text: short(e.url) };
    case "session.end":
      return { tone: "info", label: "answer", text: short(e.final, 300) };
    default:
      return null;
  }
}

export default function Trace({ events }: { events: TraceEvent[] }) {
  const rows = events.map(describe).filter((r): r is Row => r !== null);
  return (
    <ol className="trace">
      {rows.map((r, i) => (
        <li key={i} className={`trace-row ${r.tone}`}>
          <span className="trace-label">{r.label}</span>
          <span className="trace-text">{r.text}</span>
        </li>
      ))}
    </ol>
  );
}
