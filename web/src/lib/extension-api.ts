// 확장 메뉴(조치 보드·CI 게이트·API 토큰)의 백엔드 클라이언트.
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
};
