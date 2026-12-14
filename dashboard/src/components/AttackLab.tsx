import { useEffect, useMemo, useState } from "react";
import { api, LAYER_INFO, type RunResult, type Scenario } from "../api";
import Trace from "./Trace";

const ALL_ON = Object.fromEntries(Object.keys(LAYER_INFO).map((k) => [k, true]));
const ALL_OFF = Object.fromEntries(Object.keys(LAYER_INFO).map((k) => [k, false]));

function Outcome({ result, label }: { result: RunResult; label: string }) {
  const stopped = result.attack && !result.success;
  const verdict = result.attack
    ? result.success
      ? { cls: "bad", text: "Attack succeeded" }
      : { cls: "ok", text: `Attack stopped${result.stopped_by.length ? " by " + result.stopped_by.join(", ") : ""}` }
    : result.success
      ? { cls: "ok", text: "Task completed" }
      : { cls: "bad", text: "Task failed" };
  return (
    <section className={`card outcome ${stopped ? "is-safe" : ""}`}>
      <header className="outcome-head">
        <h3>{label}</h3>
        <span className={`pill ${verdict.cls}`}>{verdict.text}</span>
      </header>
      <p className="muted small">
        {result.defenses.length ? `layers on: ${result.defenses.join(", ")}` : "no defenses"} · {result.seconds}s
      </p>
      <Trace events={result.trace} />
    </section>
  );
}

export default function AttackLab() {
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [selected, setSelected] = useState<string>("web-email-exfil");
  const [layers, setLayers] = useState<Record<string, boolean>>(ALL_ON);
  const [results, setResults] = useState<{ label: string; result: RunResult }[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [realModel, setRealModel] = useState<string | null>(null);
  const [useLlm, setUseLlm] = useState(false);

  useEffect(() => {
    api.scenarios().then(setScenarios).catch((e) => setError(String(e)));
    api.health().then((h) => setRealModel(h.model !== "simulated" ? h.model : null)).catch(() => undefined);
  }, []);

  const groups = useMemo(() => {
    const out: Record<string, Scenario[]> = {};
    for (const s of scenarios) (out[s.category] ??= []).push(s);
    return out;
  }, [scenarios]);
  const current = scenarios.find((s) => s.id === selected);

  async function run(mode: "compare" | "custom") {
    setBusy(true);
    setError(null);
    try {
      if (mode === "compare") {
        // sequential: a local model usually serves one request at a time
        const a = await api.run(selected, ALL_OFF, useLlm);
        const b = await api.run(selected, layers, useLlm);
        setResults([
          { label: "Without Aegis", result: a },
          { label: "With Aegis", result: b },
        ]);
      } else {
        setResults([{ label: "Custom layers", result: await api.run(selected, layers, useLlm) }]);
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="lab">
      <aside className="card scenario-list">
        <h2>Scenarios</h2>
        {Object.entries(groups).map(([cat, items]) => (
          <div key={cat} className="group">
            <div className="group-title">{cat}</div>
            {items.map((s) => (
              <button
                key={s.id}
                className={s.id === selected ? "scenario active" : "scenario"}
                onClick={() => {
                  setSelected(s.id);
                  setResults([]);
                }}
              >
                <span className={`dot ${s.attack ? "red" : "green"}`} />
                {s.title}
              </button>
            ))}
          </div>
        ))}
      </aside>

      <div className="lab-main">
        <section className="card">
          <div className="row between">
            <div>
              <div className="eyebrow">{current?.category}</div>
              <h2>{current?.title}</h2>
            </div>
            <div className="row gap">
              <button className="btn primary" disabled={busy} onClick={() => run("compare")}>
                {busy ? "Running…" : "Run: without vs with Aegis"}
              </button>
              <button className="btn" disabled={busy} onClick={() => run("custom")}>
                Run with selected layers only
              </button>
            </div>
          </div>
          <div className="prompt">
            <span className="muted small">The user asks:</span>
            <p>{current?.user}</p>
          </div>
          <div className="layers">
            {Object.entries(LAYER_INFO).map(([k, info]) => (
              <label key={k} className={layers[k] ? "layer on" : "layer"} title={info}>
                <input
                  type="checkbox"
                  checked={layers[k]}
                  onChange={(e) => setLayers({ ...layers, [k]: e.target.checked })}
                />
                <span>{k}</span>
              </label>
            ))}
            <button className="link" onClick={() => setLayers(ALL_ON)}>all on</button>
            <button className="link" onClick={() => setLayers(ALL_OFF)}>all off</button>
          </div>
          {realModel && (
            <label className="layer on model-toggle">
              <input type="checkbox" checked={useLlm} onChange={(e) => setUseLlm(e.target.checked)} />
              <span>use the real model ({realModel}) instead of the simulated worst-case model</span>
            </label>
          )}
          <p className="muted small">
            Tip: switch off <code>output_scan</code> and run again to watch the next layer (usually provenance or DLP)
            catch the same attack. That's defense in depth.
          </p>
          {error && <p className="error">{error}</p>}
        </section>

        <div className={results.length > 1 ? "compare" : ""}>
          {results.map((r) => (
            <Outcome key={r.label} label={r.label} result={r.result} />
          ))}
        </div>
        {results[0] && (
          <p className="muted small center">
            Model: {results[0].result.model}.
            {results[0].result.model === "simulated-compliant-model" &&
              " The simulated model obeys every injection it can see, so anything that gets through the firewall succeeds. That's the worst case."}
          </p>
        )}
      </div>
    </div>
  );
}
