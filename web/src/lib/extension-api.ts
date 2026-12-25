// 확장 메뉴의 백엔드 클라이언트.
import { http } from "@/lib/api";

export type RemediationState = "todo" | "doing" | "verify" | "done";
export type Tier = "T1" | "T2" | "T3" | "T4";

export interface RemediationMember {
  id: number;
  task_id: number | null;
  name: string;
  severity: string;
  status: string;
  retest: string;
  open: boolean;
  risk: number;
  created_at: string;
}

export interface RemediationItem {
  key: string;
  title: string;
  vulnclass: string;
  category: string;
  target: string;
  severity: string;
  tier: Tier;
  score: number;
  risk: number;
  factors: { confidence: number; likelihood: number; impact: number; reach: number };
  open_count: number;
  kev: boolean;
  members: RemediationMember[];
  state: RemediationState;
  assignee: string;
  due_on: string;
  note: string;
}

export interface GatePolicy {
  task: string;
  failOn: string;
  max: number;
  verifiedOnly: boolean;
}

export interface GateResult {
  task_id: string;
  task_status: string;
  verdict: "pass" | "fail" | "incomplete";
  counts: Record<string, number>;
  blocking: RemediationMember[];
}

export interface ApiToken {
  id: number;
  name: string;
  scope: "ci" | "report";
  hint: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
}

export interface ImportResult {
  tool: string;
  added: number;
  duplicate: number;
  info: number;
  packages: number; // SBOM 에서 조회한 패키지 수
  skipped: number; // SBOM 에서 버전이 없어 건너뛴 수
  preview: { vulnclass: string; name: string; severity: string; summary: string }[];
}

export interface CveRow {
  cve: string;
  findings: number[];
  intel: { epss: number | null; kev: boolean; kev_name: string; ransomware: boolean; fetched_at: string } | null;
}

export interface StandardCount {
  id: string;
  findings: number[];
  worst: string;
}

export interface Standards {
  owasp: StandardCount[];
  attack: StandardCount[];
  unmapped: number[];
  layer: Record<string, unknown>;
}

export type ChangeKind = "new" | "gone" | "same";

export interface Comparison {
  items: { key: string; name: string; target: string; severity: string; change: ChangeKind }[];
  base_status: string;
  head_status: string;
}

export type SlaDays = Record<"critical" | "high" | "medium" | "low", number>;

export interface GuidanceNote {
  id: number;
  keyword: string;
  title: string;
  body: string;
}

export interface KevWatch {
  keywords: string[];
  checked_at: string;
  total: number;
  items: {
    cve: string;
    vendor: string;
    product: string;
    name: string;
    added_on: string;
    ransomware: boolean;
    keyword: string;
  }[];
}

export interface AssetChange {
  id: number;
  type: string;
  label: string;
  created_at: string;
  last_seen: string;
}

export interface AssetChanges {
  new: AssetChange[];
  new_total: number;
  stale: AssetChange[];
  stale_total: number;
}

export type WstgStatus = "" | "pass" | "fail" | "na";

export interface WstgItem {
  id: string;
  title: string;
  agent_used: boolean;
  status: WstgStatus;
  note: string;
}

// 100만 토큰당 달러. 캐시 단가가 없으면 입력 단가로 계산한다.
export interface ModelPrice {
  input: number;
  output: number;
  cache_read?: number;
  cache_write?: number;
}

export interface TaskBudget {
  usd: number;
  tokens: number;
}

export interface TaskCost {
  task_id: string;
  tokens: number;
  cost_usd: number;
  unpriced: string[];
  models: {
    model: string;
    calls: number;
    input_tokens: number;
    output_tokens: number;
    cost_usd: number;
    priced: boolean;
  }[];
  budget: TaskBudget;
  exceeded: boolean;
}

export interface LlmCost {
  prices: Record<string, ModelPrice>;
  items: (TaskCost & { name: string; status: string })[];
}

export interface TestAccount {
  id: number;
  name: string;
  username: string;
  login_url: string;
  note: string;
  has_password: boolean;
  has_totp: boolean;
}

export const formatUsd = (v: number) =>
  v.toLocaleString("en-US", { style: "currency", currency: "USD", maximumFractionDigits: v < 1 ? 4 : 2 });

const post = (body: unknown) => ({ method: "POST", body: JSON.stringify(body) });

export function gateQuery(p: GatePolicy): string {
  const q = new URLSearchParams({ task: p.task, fail_on: p.failOn, max: String(p.max) });
  if (p.verifiedOnly) q.set("verified", "1");
  return q.toString();
}

export const extensionApi = {
  remediations: (task?: string) =>
    http<{ items: RemediationItem[] | null }>(`/remediations${task ? `?task=${encodeURIComponent(task)}` : ""}`).then(
      (r) => r.items ?? [],
    ),
  saveRemediation: (v: Pick<RemediationItem, "key" | "state" | "assignee" | "due_on" | "note">) =>
    http<{ ok: boolean }>("/remediations", { method: "PUT", body: JSON.stringify(v) }),
  gate: (p: GatePolicy) => http<GateResult>(`/ci/gate?${gateQuery(p)}`),
  tokens: () => http<{ items: ApiToken[] | null }>("/api-tokens").then((r) => r.items ?? []),
  createToken: (v: { name: string; scope: string; days: number }) =>
    http<{ token: string; item: ApiToken }>("/api-tokens", { method: "POST", body: JSON.stringify(v) }),
  revokeToken: (id: number) => http<{ ok: boolean }>(`/api-tokens/${id}`, { method: "DELETE" }),
  importScan: (v: { task: string; content: string; dry_run: boolean }) =>
    http<ImportResult>("/extension/import", post(v)),
  cves: () => http<{ items: CveRow[] }>("/extension/cves").then((r) => r.items),
  checkSbom: (v: { task: string; content: string; dry_run: boolean }) => http<ImportResult>("/extension/sbom", post(v)),
  kevWatch: () => http<KevWatch>("/extension/kev-watch"),
  saveKevWatch: (keywords: string[]) =>
    http<KevWatch>("/extension/kev-watch", { method: "PUT", body: JSON.stringify({ keywords }) }),
  refreshKevWatch: () => http<KevWatch>("/extension/kev-watch", { method: "POST" }),
  assetChanges: (days: string) => http<AssetChanges>(`/extension/asset-changes?days=${days}`),
  wstg: (task: string) => http<{ items: WstgItem[] }>(`/extension/wstg?task=${task}`).then((r) => r.items),
  saveWstg: (v: { task: string; id: string; status: WstgStatus; note: string }) =>
    http<{ ok: boolean }>("/extension/wstg", { method: "PUT", body: JSON.stringify(v) }),
  // 빈 목록이면 미해결 취약점에 나온 CVE 전부를 조회한다.
  refreshCves: (cves: string[]) => http<{ items: CveRow[] }>("/extension/cves", post({ cves })).then((r) => r.items),
  standards: (task?: string) => http<Standards>(`/extension/standards${task ? `?task=${task}` : ""}`),
  compare: (base: string, head: string) => http<Comparison>(`/extension/compare?base=${base}&head=${head}`),
  llmCost: () => http<LlmCost>("/llm/cost"),
  savePrices: (v: Record<string, ModelPrice>) =>
    http<LlmCost>("/llm/prices", { method: "PUT", body: JSON.stringify(v) }),
  taskCost: (task: string) => http<TaskCost>(`/tasks/${task}/cost`),
  saveBudget: (task: string, v: TaskBudget) =>
    http<TaskCost>(`/tasks/${task}/budget`, { method: "PUT", body: JSON.stringify(v) }),
  testAccounts: (task: string) => http<{ items: TestAccount[] }>(`/tasks/${task}/test-accounts`).then((r) => r.items),
  addTestAccount: (
    task: string,
    v: Pick<TestAccount, "name" | "username" | "login_url" | "note"> & { password: string; totp: string },
  ) => http<TestAccount>(`/tasks/${task}/test-accounts`, post(v)),
  deleteTestAccount: (task: string, id: number) =>
    http<{ ok: boolean }>(`/tasks/${task}/test-accounts/${id}`, { method: "DELETE" }),
  sla: () => http<SlaDays>("/extension/sla"),
  saveSla: (v: SlaDays) => http<SlaDays>("/extension/sla", { method: "PUT", body: JSON.stringify(v) }),
  guidance: () => http<{ items: GuidanceNote[] }>("/extension/guidance").then((r) => r.items),
  saveGuidance: (v: GuidanceNote) => http<{ ok: boolean }>("/extension/guidance", post(v)),
  deleteGuidance: (id: number) => http<{ ok: boolean }>(`/extension/guidance/${id}`, { method: "DELETE" }),
};
