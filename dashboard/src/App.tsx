import { useEffect, useState } from "react";
import { api, type Health } from "./api";
import AttackLab from "./components/AttackLab";
import Scanner from "./components/Scanner";
import Bench from "./components/Bench";
import AuditView from "./components/AuditView";
import Mountains from "./components/Mountains";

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
    <>
      <header className="toolbar">
        <div className="toolbar-inner">
          <span className="wordmark">Aegis</span>
          <nav className="tabs" aria-label="Sections">
            {TABS.map((t) => (
              <button
                key={t.id}
                className="tab"
                aria-current={tab === t.id ? "page" : undefined}
                onClick={() => setTab(t.id)}
              >
                {t.label}
              </button>
            ))}
          </nav>
          <span className={offline ? "conn conn-bad" : "conn"}>
            {offline ? "Gateway not reachable. Is aegis serve running?" : health ? `Model: ${health.model}` : "Connecting"}
          </span>
        </div>
      </header>
      <main className="page">
        {tab === "lab" && <AttackLab />}
        {tab === "scanner" && <Scanner />}
        {tab === "bench" && <Bench />}
        {tab === "audit" && <AuditView />}
      </main>
      <Mountains />
    </>
  );
}
