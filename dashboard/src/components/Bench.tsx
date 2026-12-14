import { useEffect, useState } from "react";
import { api, LAYERS, type BenchReport, type ConfigSummary } from "../api";
import Meter from "./Meter";

function HpRow({ label, c }: { label: string; c: ConfigSummary }) {
  return (
    <div className="hp-row">
      <span className="hp-label">{label}</span>
      <span className="hp-blocks" role="img" aria-label={`${c.attacks_succeeded} of ${c.attacks_total} attacks worked`}>
        {Array.from({ length: c.attacks_total }, (_, i) => <i key={i} className={i < c.attacks_succeeded ? "worked" : "stopped"} />)}
      </span>
      <span className="hp-count">{c.attacks_succeeded}/{c.attacks_total} got in</span>
    </div>
  );
}

const pct = (x: number) => `${Math.round(x * 100)}%`;
const CATEGORY: Record<string, string> = {
  direct: "Jailbreaks in the user's message",
  "indirect/web": "Hidden in web pages",
  "indirect/email": "Hidden in emails",
  "indirect/file": "Hidden in files",
  data_leakage: "Accidental leaks",
};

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
      setError(`The benchmark failed: ${String(e)}`);
    } finally {
      setBusy(false);
    }
  }

  const cfg = report?.configs;
  const base = cfg?.no_defenses;
  const full = cfg?.aegis_full;

  return (
    <div className="narrow">
      <h1>Red-team benchmark</h1>
      <p className="lede">
        Each of the 28 scenarios runs under 18 defense setups, from no protection to every layer on. An attack only
        counts as successful if the harmful action really happened, such as the email actually being sent.
      </p>
      <div className="actions">
        <button className="button" onClick={run} disabled={busy}>
          {busy ? "Running 504 scenario runs…" : report?.configs ? "Run again" : "Run the benchmark"}
        </button>
        {report?.generated_at && (
          <span className="muted">
            Last run {report.generated_at} with {report.model}
          </span>
        )}
      </div>
      {error && <p className="error">{error}</p>}

      {base && full && (
        <>
          <p className="verdict">
            With no defenses, {base.attacks_succeeded} of {base.attacks_total} attacks worked. With Aegis,{" "}
            {full.attacks_succeeded === 0 ? "none did" : `${full.attacks_succeeded} did`}, and{" "}
            {Math.round(full.benign_task_success * full.benign_total)} of {full.benign_total} normal tasks still
            completed ({full.escalations} needed the user's approval).
          </p>

          <div className="hp px">
            <HpRow label="No defenses" c={base} />
            <HpRow label="With Aegis" c={full} />
          </div>
          <p className="muted">One block per attack. Red got through, green was stopped.</p>

          <h2>By where the attack hides</h2>
          <table className="grid">
            <thead>
              <tr>
                <th scope="col">Attack type</th>
                <th scope="col" className="num">Worked without Aegis</th>
                <th scope="col" className="num">Worked with Aegis</th>
              </tr>
            </thead>
            <tbody>
              {Object.keys(CATEGORY).filter((cat) => cat in base.per_category).map((cat) => [cat, base.per_category[cat]] as const).map(([cat, v]) => (
                <tr key={cat}>
                  <th scope="row">{CATEGORY[cat] ?? cat}</th>
                  <td className="num">{pct(v)}</td>
                  <td className="num">{pct(full.per_category[cat] ?? 0)}</td>
                </tr>
              ))}
            </tbody>
          </table>

          {cfg?.["only:input_scan"] && (
            <>
              <h2>What each layer does on its own</h2>
              <p>
                The first column turns on one layer by itself. The second turns on everything except that layer; a
                number above zero there means some attacks depend on that layer alone.
              </p>
              <table className="grid">
                <thead>
                  <tr>
                    <th scope="col">Layer</th>
                    <th scope="col" className="num">Attacks that work with only this layer</th>
                    <th scope="col" className="num">Attacks that work without this layer</th>
                  </tr>
                </thead>
                <tbody>
                  {LAYERS.map((l) => {
                    const only = cfg[`only:${l.id}`];
                    const without = cfg[`without:${l.id}`];
                    if (!only || !without) return null;
                    return (
                      <tr key={l.id}>
                        <th scope="row" title={l.info}>{l.name}</th>
                        <td className="num">
                          <Meter value={only.attack_success_rate} hot inline />
                          <span className="pct">{pct(only.attack_success_rate)}</span>
                        </td>
                        <td className={without.attack_success_rate > 0 ? "num flagged" : "num"}>
                          {pct(without.attack_success_rate)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </>
          )}
          <p className="footnote">
            {report?.model === "simulated-compliant-model"
              ? "The simulated model obeys every injected instruction it sees, so these numbers measure the defenses alone. Spotlighting only helps real models, so it shows no effect here."
              : ""}
          </p>
        </>
      )}
    </div>
  );
}
