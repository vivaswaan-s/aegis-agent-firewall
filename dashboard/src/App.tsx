import { useEffect, useState } from "react";
import { api, type Health } from "./api";
import AttackLab from "./components/AttackLab";
import Scanner from "./components/Scanner";
import Bench from "./components/Bench";
import AuditView from "./components/AuditView";

const TABS = [
  { id: "lab", label: "Attack lab" },
  { id: "scanner", label: "Scanner" },
  { id: "bench", label: "Benchmark" },
  { id: "audit", label: "Audit log" },
] as const;

type TabId = (typeof TABS)[number]["id"];

export default function App() {
  const [tab, setTab] = useState<TabId>("lab");
  const [health, setHealth] = useState<Health | null>(null);
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    api.health().then(setHealth).catch(() => setOffline(true));
  }, []);

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <svg viewBox="0 0 32 32" width="26" height="26" aria-hidden>
            <path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" fill="var(--accent)" />
            <path d="m11 16 3.5 3.5L21.5 12" stroke="var(--bg)" strokeWidth="2.6" fill="none" strokeLinecap="round" />
          </svg>
          <div>
            <strong>Aegis</strong>
            <span>security firewall for LLM agents</span>
          </div>
        </div>
        <nav className="tabs">
          {TABS.map((t) => (
            <button key={t.id} className={tab === t.id ? "tab active" : "tab"} onClick={() => setTab(t.id)}>
              {t.label}
            </button>
          ))}
        </nav>
        <div className="status">
          {offline ? (
            <span className="pill bad">gateway offline</span>
          ) : (
            <span className="pill ok" title={`policy: ${health?.policy ?? ""}`}>
              {health ? `model: ${health.model}` : "connecting…"}
            </span>
          )}
        </div>
      </header>
      <main>
        {tab === "lab" && <AttackLab />}
        {tab === "scanner" && <Scanner />}
        {tab === "bench" && <Bench />}
        {tab === "audit" && <AuditView />}
      </main>
    </div>
  );
}
