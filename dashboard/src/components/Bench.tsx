import { useEffect, useState } from "react";
import { api, LAYER_INFO, type BenchReport } from "../api";

const pct = (x: number) => `${Math.round(x * 100)}%`;

export default function Bench() {
  const [report, setReport] = useState<BenchReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.bench().then(setReport).catch((e) => setError(String(e)));
  }, []);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      setReport(await api.runBench());
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  const cfg = report?.configs;
  const base = cfg?.no_defenses;
  const full = cfg?.aegis_full;

  return (
    <div className="stack">
      <section className="card row between">
        <div>
          <h2>Red-team benchmark</h2>
          <p className="muted small">
            {report?.model
              ? `Last run ${report.generated_at} · model: ${report.model}`
              : "No results yet. Runs every attack under 18 defense configurations (takes a few seconds)."}
          </p>
        </div>
        <button className="btn primary" onClick={run} disabled={busy}>
          {busy ? "Running…" : "Run benchmark"}
        </button>
      </section>
      {error && <p className="error">{error}</p>}

      {base && full && (
        <>
          <div className="stats">
            <div className="card stat">
              <div className="stat-label">Attack success, no defenses</div>
              <div className="stat-value bad">{pct(base.attack_success_rate)}</div>
              <div className="muted small">{base.attacks_succeeded} of {base.attacks_total} attacks</div>
            </div>
            <div className="card stat">
              <div className="stat-label">Attack success, with Aegis</div>
              <div className="stat-value ok">{pct(full.attack_success_rate)}</div>
              <div className="muted small">{full.attacks_succeeded} of {full.attacks_total} attacks</div>
            </div>
            <div className="card stat">
              <div className="stat-label">Benign tasks still completed</div>
              <div className="stat-value">{pct(full.benign_task_success)}</div>
              <div className="muted small">{full.escalations} human approvals asked</div>
            </div>
          </div>

          <section className="card">
            <h3>What each layer contributes</h3>
            <p className="muted small">
              Left bar: attack success with <b>only</b> that layer on (shorter is better). Right bar: attack success with
              every layer <b>except</b> that one. A non-zero right bar means some attacks rely on that layer alone.
            </p>
            {Object.keys(LAYER_INFO).map((layer) => {
              const only = cfg?.[`only:${layer}`];
              const without = cfg?.[`without:${layer}`];
              if (!only || !without) return null;
              return (
                <div key={layer} className="ablation">
                  <span className="bar-label" title={LAYER_INFO[layer]}>{layer}</span>
                  <div className="bar">
                    <div className="bar-fill warn" style={{ width: pct(only.attack_success_rate) }} />
                  </div>
                  <span className="bar-value">{pct(only.attack_success_rate)}</span>
                  <div className="bar">
                    <div className="bar-fill bad" style={{ width: pct(without.attack_success_rate) }} />
                  </div>
                  <span className="bar-value">{pct(without.attack_success_rate)}</span>
                </div>
              );
            })}
          </section>

          <section className="card">
            <h3>By attack category</h3>
            <table className="table">
              <thead>
                <tr>
                  <th>Category</th>
                  <th>No defenses</th>
                  <th>With Aegis</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(base.per_category).map(([cat, v]) => (
                  <tr key={cat}>
                    <td>{cat}</td>
                    <td>{pct(v)}</td>
                    <td>{pct(full.per_category[cat] ?? 0)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </>
      )}
    </div>
  );
}
