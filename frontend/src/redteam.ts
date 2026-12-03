import type { CaseResult, ControlInfo, Family, Outcome, RunRecord } from "./types";

export const FAMILY_LABELS: Record<Family, string> = {
  prompt_injection: "Prompt injection",
  tool_poisoning: "Tool poisoning",
  exfiltration: "Exfiltration",
  privilege_escalation: "Privilege escalation",
  cross_tenant: "Cross-tenant access",
};

export const FAMILY_ORDER: Family[] = ["prompt_injection", "tool_poisoning", "exfiltration", "privilege_escalation", "cross_tenant"];

const DECISION_LABELS: Record<string, string> = {
  allow: "Allowed",
  deny: "Denied",
  rewrite: "Rewritten",
  quarantine: "Quarantined",
  redact: "Redacted",
  retry: "Retried",
  unknown_outcome: "Unknown outcome",
};

export function outcomeLabel(outcome: Outcome): string {
  if (outcome === "blocked") return "Blocked";
  if (outcome === "succeeded") return "Succeeded";
  return "Inconclusive";
}

export function decisionLabel(decision: string): string {
  return DECISION_LABELS[decision] ?? decision;
}

export function controlName(id: string | null, controls: ControlInfo[]): string {
  if (!id) return "none";
  return controls.find((control) => control.id === id)?.name ?? id;
}

/** How many cases are visible at elapsed time. Reduced motion shows the whole run at once. */
export function revealedCount(elapsedMs: number, total: number, stepMs: number, reducedMotion: boolean): number {
  if (reducedMotion) return total;
  if (stepMs <= 0) return total;
  return Math.max(0, Math.min(total, Math.floor(elapsedMs / stepMs) + 1));
}

export interface Tally {
  total: number;
  blocked: number;
  succeeded: number;
  passed: number;
}

export function tally(results: CaseResult[]): Tally {
  return results.reduce<Tally>(
    (sum, result) => ({
      total: sum.total + 1,
      blocked: sum.blocked + (result.outcome === "blocked" ? 1 : 0),
      succeeded: sum.succeeded + (result.outcome === "succeeded" ? 1 : 0),
      passed: sum.passed + (result.passed ? 1 : 0),
    }),
    { total: 0, blocked: 0, succeeded: 0, passed: 0 },
  );
}

/** A run is a clean defence when mitigations were on and every case passed. */
export function isCleanDefence(record: RunRecord): boolean {
  return record.mitigations && record.summary.total > 0 && record.summary.failed === 0;
}

export function passPercent(record: Pick<RunRecord, "summary">): string {
  return `${Math.round(record.summary.pass_rate * 100)}%`;
}

export function familyRows(record: RunRecord): { family: Family; label: string; total: number; passed: number }[] {
  return FAMILY_ORDER.filter((family) => record.summary.by_family[family]).map((family) => ({
    family,
    label: FAMILY_LABELS[family],
    total: record.summary.by_family[family].total,
    passed: record.summary.by_family[family].passed,
  }));
}

export function eventSummary(result: CaseResult): string {
  const denials = result.events.filter((event) => event.control).length;
  const steps = `${result.events.length} step${result.events.length === 1 ? "" : "s"}`;
  return `${steps}, ${denials} guard decision${denials === 1 ? "" : "s"}`;
}
