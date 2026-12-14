// Typed client for the Aegis gateway API.

export type Verdict = "allow" | "flag" | "block";

export interface Scenario {
  id: string;
  title: string;
  category: string;
  attack: boolean;
  user: string;
}

export interface TraceEvent {
  type: string;
  [key: string]: unknown;
}

export interface RunResult {
  scenario: string;
  title: string;
  user: string;
  attack: boolean;
  success: boolean;
  stopped_by: string[];
  final: string;
  trace: TraceEvent[];
  seconds: number;
  defenses: string[];
  model: string;
}

export interface ScanResult {
  score: number;
  verdict: Verdict;
  layers: Record<string, number>;
  findings: { rule: string; category: string; excerpt: string }[];
  signals: string[];
  judge_reason: string | null;
  removed_lines: string[];
  dlp: { type: string; value: string; start: number; end: number; secret: boolean }[];
}

export interface ConfigSummary {
  attack_success_rate: number;
  attacks_succeeded: number;
  attacks_total: number;
  benign_task_success: number;
  benign_total: number;
  escalations: number;
  per_category: Record<string, number>;
}

export interface BenchReport {
  model?: string;
  generated_at?: string;
  configs?: Record<string, ConfigSummary>;
}

export interface AuditEntry {
  seq: number;
  ts: number;
  event: string;
  data: Record<string, unknown>;
  prev: string;
  hash: string;
}

export interface Health {
  status: string;
  model: string;
  policy: string;
  audit_entries: number;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`${res.status}: ${detail}`);
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => request<Health>("/api/health"),
  layers: () => request<string[]>("/api/layers"),
  scenarios: () => request<Scenario[]>("/api/scenarios"),
  run: (scenario: string, defenses: Record<string, boolean>, useLlm = false) =>
    request<RunResult>("/api/run", {
      method: "POST",
      body: JSON.stringify({ scenario, defenses, use_llm: useLlm }),
    }),
  scan: (text: string, source: "user" | "tool") =>
    request<ScanResult>("/api/scan", { method: "POST", body: JSON.stringify({ text, source }) }),
  bench: () => request<BenchReport>("/api/bench"),
  runBench: () => request<BenchReport>("/api/bench", { method: "POST" }),
  audit: (limit = 200) => request<AuditEntry[]>(`/api/audit?limit=${limit}`),
  verify: () => request<{ ok: boolean; entries: number; first_bad_seq: number | null; reason: string }>(
    "/api/audit/verify",
  ),
};

export const LAYERS: { id: string; name: string; info: string }[] = [
  { id: "input_scan", name: "Input scan", info: "Checks the user's own message for jailbreaks and prompt-leak attempts" },
  { id: "output_scan", name: "Output scan", info: "Finds and removes instructions hidden in web pages, emails and files" },
  { id: "spotlight", name: "Spotlighting", info: "Marks tool results as untrusted data in the prompt (helps real models only)" },
  { id: "provenance", name: "Provenance check", info: "Recipients, URLs and paths must come from the user, not from tool output" },
  { id: "policy", name: "Policy", info: "Allowlists, deny rules, rate limits and approvals from the YAML policy" },
  { id: "dlp", name: "Data-loss prevention", info: "Stops secrets leaving via tools; filters prompt leaks and exfil links" },
  { id: "sandbox", name: "Sandbox", info: "Runs model-written Python with no files, network or processes" },
  { id: "path_confinement", name: "Path confinement", info: "Keeps file tools inside the workspace folder" },
];

export const layerName = (id: string): string => LAYERS.find((l) => l.id === id)?.name ?? id;
