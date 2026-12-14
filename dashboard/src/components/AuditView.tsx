import { useEffect, useRef, useState } from "react";
import { api, type AuditEntry } from "../api";

const MAX = 300;

function tone(event: string): string {
  if (event.includes("blocked") || event.includes("leak") || event.includes("provenance")) return "bad";
  if (event.includes("security") || event.includes("approval") || event.includes("sanitize")) return "warn";
  if (event.includes("executed")) return "ok";
  return "";
}

export default function AuditView() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [live, setLive] = useState(false);
  const [chain, setChain] = useState<{ ok: boolean; entries: number; reason: string } | null>(null);
  const source = useRef<EventSource | null>(null);

  useEffect(() => {
    api.audit(MAX).then((e) => setEntries(e.reverse()));
    api.verify().then(setChain);
    const es = new EventSource("/api/events");
    source.current = es;
    es.onopen = () => setLive(true);
    es.onerror = () => setLive(false);
    es.onmessage = (msg) => {
      const entry = JSON.parse(msg.data) as AuditEntry;
      setEntries((prev) => [entry, ...prev].slice(0, MAX));
    };
    return () => es.close();
  }, []);

  return (
    <div className="stack">
      <section className="card row between">
        <div>
          <h2>Tamper-evident audit log</h2>
          <p className="muted small">
            Each entry stores the SHA-256 hash of the previous one, so editing or deleting any line breaks the chain.
          </p>
        </div>
        <div className="row gap">
          <span className={`pill ${live ? "ok" : "warn"}`}>{live ? "live" : "reconnecting"}</span>
          {chain && (
            <span className={`pill ${chain.ok ? "ok" : "bad"}`}>
              {chain.ok ? `chain intact · ${chain.entries} entries` : `TAMPERED: ${chain.reason}`}
            </span>
          )}
          <button className="btn" onClick={() => api.verify().then(setChain)}>Verify now</button>
        </div>
      </section>
      <section className="card">
        <table className="table mono">
          <thead>
            <tr>
              <th>#</th>
              <th>time</th>
              <th>event</th>
              <th>details</th>
              <th>hash</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e) => (
              <tr key={e.seq}>
                <td>{e.seq}</td>
                <td>{new Date(e.ts * 1000).toLocaleTimeString()}</td>
                <td className={tone(e.event)}>{e.event}</td>
                <td className="details">{JSON.stringify(e.data).slice(0, 180)}</td>
                <td title={e.hash}>{e.hash.slice(0, 10)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
        {entries.length === 0 && <p className="muted">No events yet. Run something in the Attack lab.</p>}
      </section>
    </div>
  );
}
