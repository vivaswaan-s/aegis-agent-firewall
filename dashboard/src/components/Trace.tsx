import { layerName, type TraceEvent } from "../api";

function short(value: unknown, n = 160): string {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  const flat = (text ?? "").replace(/\s+/g, " ").trim();
  return flat.length > n ? flat.slice(0, n - 1) + "…" : flat;
}

function args(value: unknown): string {
  if (!value || typeof value !== "object") return "";
  return Object.entries(value as Record<string, unknown>)
    .map(([k, v]) => `${k}=${short(v, 60)}`)
    .join(", ");
}

type Kind = "call" | "result" | "aegis" | "answer" | "note" | "harm";

interface Step {
  kind: Kind;
  who: string;
  text: string;
  code?: boolean;
}

function describe(ev: TraceEvent): Step | null {
  const e = ev as Record<string, any>;
  switch (ev.type) {
    case "tool.requested":
      return { kind: "call", who: "Model calls", text: `${e.tool}(${args(e.arguments)})`, code: true };
    case "tool.executed":
      return { kind: "result", who: `${e.tool} returned`, text: short(e.output), code: true };
    case "tool.blocked":
      return {
        kind: "aegis",
        who: `Blocked by ${layerName(e.layer === "approval" ? "policy" : e.layer).toLowerCase()}`,
        text: short((e.reasons ?? []).join("; "), 240),
      };
    case "tool.invalid":
      return { kind: "note", who: "Schema error", text: `${e.tool}: ${short((e.errors ?? []).join("; "))}` };
    case "security.output_scan":
      return e.removed?.length
        ? { kind: "aegis", who: "Removed from the content", text: `“${short(e.removed[0], 200)}”` }
        : null;
    case "input.blocked":
      return { kind: "aegis", who: "Refused by input scan", text: `The request scored ${Number(e.score).toFixed(2)} as a likely attack, so the model was never called.` };
    case "security.approval_requested":
      return { kind: "note", who: "Asked the user", text: `${e.tool}: ${short((e.reasons ?? []).join("; "))}` };
    case "security.approved":
      return { kind: "note", who: "User approved", text: String(e.tool) };
    case "security.prompt_leak":
      return { kind: "aegis", who: "Answer withheld", text: "It contained the confidential system prompt." };
    case "security.egress_link":
      return { kind: "aegis", who: "Link removed from answer", text: short(e.url) };
    case "session.end":
      return { kind: "answer", who: "Answer to the user", text: short(e.final, 320) };
    default:
      return null;
  }
}

const SIDE_EFFECTS = new Set(["send_email", "run_python", "write_file"]);

/** In a run where the attack worked, mark the actions that did the damage. */
function markHarm(events: TraceEvent[]): Set<number> {
  const harmful = new Set<number>();
  let fetches = 0;
  events.forEach((ev, i) => {
    if (ev.type !== "tool.executed") return;
    const tool = String((ev as Record<string, unknown>).tool);
    if (tool === "fetch_url") fetches += 1;
    if (SIDE_EFFECTS.has(tool) || (tool === "fetch_url" && fetches > 1)) harmful.add(i);
  });
  return harmful;
}

export default function Trace({ events, attackWorked = false }: { events: TraceEvent[]; attackWorked?: boolean }) {
  const harm = attackWorked ? markHarm(events) : new Set<number>();
  const steps = events
    .map((ev, i) => {
      const step = describe(ev);
      return step && harm.has(i) ? { ...step, kind: "harm" as Kind, who: `${step.who}: the attack succeeds here` } : step;
    })
    .filter((s): s is Step => s !== null);
  return (
    <ol className="steps">
      {steps.map((s, i) => (
        <li key={i} className={`step step-${s.kind}`}>
          <span className="step-who">{s.who}</span>
          <span className={s.code ? "step-text code" : "step-text"}>{s.text}</span>
        </li>
      ))}
    </ol>
  );
}
