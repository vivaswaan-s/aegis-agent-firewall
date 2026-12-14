import { useEffect, useState } from "react";
import { api, type AuditEntry } from "../api";

const MAX = 300;

function describe(e: AuditEntry): string {
  const d = e.data as Record<string, any>;
  const tool = d.tool ? `${d.tool}: ` : "";
  if (Array.isArray(d.reasons)) return tool + d.reasons.join("; ");
  if (d.tool && d.arguments && typeof d.arguments === "object") {
    const args = Object.entries(d.arguments as Record<string, unknown>)
      .map(([k, v]) => `${k}=${String(v).replace(/\s+/g, " ").slice(0, 50)}`)
      .join(", ");
    const out = typeof d.output === "string" ? `, returned “${d.output.replace(/\s+/g, " ").slice(0, 80)}”` : "";
    return `${d.tool}(${args})${out}`;
  }
  if (Array.isArray(d.removed) && d.removed.length) return `${tool}removed “${String(d.removed[0]).slice(0, 120)}”`;
  if (typeof d.final === "string") return d.final;
  if (typeof d.user_input === "string") return d.user_input;
  return JSON.stringify(d).slice(0, 200);
}

export default function AuditView() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [live, setLive] = useState(false);
  const [chain, setChain] = useState<{ ok: boolean; entries: number; reason: string } | null>(null);
  const [checking, setChecking] = useState(false);

  useEffect(() => {
    api.audit(MAX).then((e) => setEntries(e.reverse()));
    api.verify().then(setChain);
    const es = new EventSource("/api/events");
    es.onopen = () => setLive(true);
    es.onerror = () => setLive(false);
    es.onmessage = (msg) => {
      const entry = JSON.parse(msg.data) as AuditEntry;
      setEntries((prev) => [entry, ...prev].slice(0, MAX));
    };
    return () => es.close();
  }, []);

  async function verify() {
    setChecking(true);
    setChain(await api.verify());
    setChecking(false);
  }

  return (
    <div>
      <h1>Audit log</h1>
      <p className="lede">
        Every decision is written here. Each entry includes the SHA-256 hash of the one before it, so changing or
        deleting any line breaks the chain from that point on.
      </p>
      <div className="actions">
        <button className="button secondary" onClick={verify} disabled={checking}>
          {checking ? "Checking…" : "Check the chain"}
        </button>
        {chain && (
          <span className={chain.ok ? "status-ok" : "status-bad"}>
            {chain.ok
              ? `Intact: all ${chain.entries} entries link correctly.`
              : `Tampered: ${chain.reason}.`}
          </span>
        )}
        <span className="muted">{live ? "New entries appear as they happen." : "Reconnecting to the live feed…"}</span>
      </div>

      {entries.length === 0 ? (
        <p className="empty">Nothing logged yet. Run a comparison in the attack lab and come back.</p>
      ) : (
        <table className="grid log px">
          <thead>
            <tr>
              <th scope="col" className="num">#</th>
              <th scope="col">Time</th>
              <th scope="col">Event</th>
              <th scope="col">Details</th>
              <th scope="col">Hash</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e) => (
              <tr key={e.seq} className={e.event.includes("blocked") ? "row-blocked" : undefined}>
                <td className="num">{e.seq}</td>
                <td className="nowrap">{new Date(e.ts * 1000).toLocaleTimeString()}</td>
                <td className="code nowrap">{e.event}</td>
                <td className="details">{describe(e)}</td>
                <td className="code" title={e.hash}>{e.hash.slice(0, 12)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
