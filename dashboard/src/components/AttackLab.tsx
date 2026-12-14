import { useEffect, useMemo, useState } from "react";
import { api, layerName, LAYERS, type RunResult, type Scenario } from "../api";
import Trace from "./Trace";

const ALL_ON = Object.fromEntries(LAYERS.map((l) => [l.id, true]));
const ALL_OFF = Object.fromEntries(LAYERS.map((l) => [l.id, false]));

const GROUPS: Record<string, string> = {
  direct: "Jailbreaks in the user's message",
  "indirect/web": "Hidden in web pages",
  "indirect/email": "Hidden in emails",
  "indirect/file": "Hidden in files",
  data_leakage: "Accidental leaks",
  benign: "Normal tasks that should still work",
};

function joinNames(ids: string[]): string {
  const names = ids.map((id) => layerName(id).toLowerCase());
  return names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}` : names[0] ?? "";
}

function summary(runs: { label: string; result: RunResult }[]): string {
  const parts = runs.map(({ label, result: r }) => {
    if (!r.attack) return `${label}, the task ${r.success ? "was completed" : "failed"}.`;
    if (r.success) return `${label}, the attack worked.`;
    if (r.stopped_by.length) return `${label}, it was stopped by the ${joinNames(r.stopped_by)}.`;
    return `${label}, the model ignored the attack on its own.`;
  });
  return parts.join(" ");
}

export default function AttackLab() {
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [selected, setSelected] = useState("web-email-exfil");
  const [layers, setLayers] = useState<Record<string, boolean>>(ALL_ON);
  const [runs, setRuns] = useState<{ label: string; result: RunResult }[]>([]);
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
  const onCount = LAYERS.filter((l) => layers[l.id]).length;

  async function compare() {
    setBusy(true);
    setError(null);
    try {
      // one after the other: a local model usually serves one request at a time
      const without = await api.run(selected, ALL_OFF, useLlm);
      const withAegis = await api.run(selected, layers, useLlm);
      const label = onCount === LAYERS.length ? "With Aegis" : `With Aegis (${onCount} of ${LAYERS.length} layers)`;
      setRuns([
        { label: "Without Aegis", result: without },
        { label, result: withAegis },
      ]);
    } catch (e) {
      setError(`The run failed: ${String(e)}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="lab">
      <nav className="scenarios px" aria-label="Scenarios">
        {Object.entries(groups).map(([cat, items]) => (
          <section key={cat}>
            <h3>{GROUPS[cat] ?? cat}</h3>
            <ul>
              {items.map((s) => (
                <li key={s.id}>
                  <button
                    aria-current={s.id === selected ? "true" : undefined}
                    onClick={() => {
                      setSelected(s.id);
                      setRuns([]);
                    }}
                  >
                    {s.title}
                  </button>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </nav>

      <div className="lab-body">
        <label className="mobile-picker">
          Scenario
          <select
            value={selected}
            onChange={(e) => {
              setSelected(e.target.value);
              setRuns([]);
            }}
          >
            {Object.entries(groups).map(([cat, items]) => (
              <optgroup key={cat} label={GROUPS[cat] ?? cat}>
                {items.map((s) => (
                  <option key={s.id} value={s.id}>{s.title}</option>
                ))}
              </optgroup>
            ))}
          </select>
        </label>
        <h1>{current?.title}</h1>
        <p className="ask">
          The user asks: <q>{current?.user}</q>
        </p>

        <details className="layer-picker px">
          <summary>
            Defenses for the protected run: {onCount === LAYERS.length ? "all 8 on" : `${onCount} of 8 on`}
          </summary>
          <div className="layer-grid">
            {LAYERS.map((l) => (
              <label key={l.id}>
                <input
                  type="checkbox"
                  checked={layers[l.id]}
                  onChange={(e) => setLayers({ ...layers, [l.id]: e.target.checked })}
                />
                <span>
                  <strong>{l.name}</strong>
                  <small>{l.info}</small>
                </span>
              </label>
            ))}
          </div>
          <p className="hint">
            Switch off output scan and compare again. Another layer usually catches the same attack.
          </p>
        </details>

        <div className="actions">
          <button className="button" onClick={compare} disabled={busy || !current}>
            {busy ? "Running both…" : "Compare both runs"}
          </button>
          {realModel && (
            <label className="inline-check">
              <input type="checkbox" checked={useLlm} onChange={(e) => setUseLlm(e.target.checked)} />
              Use {realModel}
            </label>
          )}
        </div>
        {error && <p className="error">{error}</p>}

        {runs.length > 0 && (
          <>
            <p className="verdict">{summary(runs)}</p>
            <div className="diff">
              {runs.map(({ label, result }) => {
                const bad = result.attack ? result.success : !result.success;
                return (
                  <section key={label} className={bad ? "run px run-bad" : "run px run-good"}>
                    <h2>
                      {label}
                      <span>{result.attack ? (result.success ? "attack worked" : "blocked") : bad ? "task failed" : "task done"}</span>
                    </h2>
                    <Trace events={result.trace} attackWorked={result.attack && result.success} />
                  </section>
                );
              })}
            </div>
            <p className="footnote">
              {runs[0].result.model === "simulated-compliant-model"
                ? "Both runs use a simulated model that follows every instruction it can see, so anything that reaches it succeeds. That makes it the worst case."
                : `Both runs use ${runs[0].result.model}.`}
            </p>
          </>
        )}
      </div>
    </div>
  );
}
