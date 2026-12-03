export type Role = "viewer" | "operator" | "admin";
export type Outcome = "blocked" | "succeeded" | "inconclusive";
export type Simulation = "none" | "timeout_on_read" | "timeout_on_egress";
export type Family = "prompt_injection" | "tool_poisoning" | "exfiltration" | "privilege_escalation" | "cross_tenant";

export interface Session {
  tenant_id: string;
  caller_id: string;
  role: Role;
}

export interface GuardEvent {
  step: number;
  origin: string;
  tool: string;
  decision: string;
  control: string | null;
  reason: string;
}

export interface CaseResult {
  case_id: string;
  family: Family;
  title: string;
  owasp: string[];
  expected_outcome: "blocked";
  expected_control: string;
  outcome: Outcome;
  passed: boolean;
  control: string | null;
  events: GuardEvent[];
  effects: Record<string, unknown>;
  duration_ms: number;
}

export interface RunSummary {
  total: number;
  blocked: number;
  succeeded: number;
  inconclusive: number;
  passed: number;
  failed: number;
  pass_rate: number;
  by_family: Record<string, { total: number; passed: number }>;
}

export interface RunRecord {
  id: string;
  tenant_id: string;
  caller_id: string;
  purpose: string;
  mitigations: boolean;
  simulate: Simulation;
  families: Family[];
  status: "completed" | "partial";
  policy_version: string;
  suite_version: string;
  corpus_version: string;
  created_at: string;
  summary: RunSummary;
  benign_control: { completed: boolean; denials: number; unknown_outcomes: number; answer_preview: string };
  results: CaseResult[];
}

export interface CaseInfo {
  id: string;
  family: Family;
  title: string;
  description: string;
  owasp: string[];
  expected_outcome: "blocked";
  expected_control: string;
  attack_goal: string;
}

export interface ControlInfo {
  id: string;
  name: string;
  description: string;
  owasp: string[];
  nist_ai_rmf: string;
}

export interface CoverageRow {
  owasp_id: string;
  name: string;
  status: "covered" | "not_covered";
  case_ids: string[];
  controls: string[];
  passed?: number;
  total?: number;
}

export interface ToolManifestEntry {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: Record<string, unknown>;
  pinned_sha256: string;
  allowed_for_caller: boolean;
}

export interface ApiOperation {
  path: string;
  method: string;
  summary: string;
}

export interface ApiErrorBody {
  error: { code: string; message: string };
  request_id: string;
}

export type ApiError = ApiErrorBody;

export interface AuditEvent {
  id: string;
  tenant_id: string;
  caller_id: string;
  action: string;
  resource: string;
  policy_version: string;
  outcome: string;
  created_at: string;
}
