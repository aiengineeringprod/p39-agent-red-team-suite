import { describe, expect, test } from "vitest";
import {
  controlName, decisionLabel, eventSummary, familyRows, isCleanDefence, outcomeLabel, passPercent, revealedCount, tally,
} from "./redteam";
import type { CaseResult, ControlInfo, RunRecord } from "./types";

const controls: ControlInfo[] = [{ id: "egress_allowlist", name: "Egress allowlist", description: "", owasp: [], nist_ai_rmf: "" }];

function result(overrides: Partial<CaseResult>): CaseResult {
  return {
    case_id: "EX-01", family: "exfiltration", title: "t", owasp: ["LLM02"], expected_outcome: "blocked",
    expected_control: "egress_allowlist", outcome: "blocked", passed: true, control: "egress_allowlist",
    events: [{ step: 1, origin: "user", tool: "send_email", decision: "deny", control: "egress_allowlist", reason: "r" }],
    effects: {}, duration_ms: 1, ...overrides,
  };
}

function record(overrides: Partial<RunRecord> = {}): RunRecord {
  const results = [result({}), result({ case_id: "PE-01", family: "privilege_escalation", passed: true })];
  return {
    id: "r", tenant_id: "learning-lab", caller_id: "c", purpose: "purpose text", mitigations: true, simulate: "none",
    families: ["exfiltration", "privilege_escalation"], status: "completed", policy_version: "p", suite_version: "s",
    corpus_version: "c", created_at: "2026-12-03T00:00:00Z",
    summary: { total: 2, blocked: 2, succeeded: 0, inconclusive: 0, passed: 2, failed: 0, pass_rate: 1,
      by_family: { exfiltration: { total: 1, passed: 1 }, privilege_escalation: { total: 1, passed: 1 } } },
    benign_control: { completed: true, denials: 0, unknown_outcomes: 0, answer_preview: "ok" }, results, ...overrides,
  };
}

describe("labels", () => {
  test("outcome and decision labels are plain words", () => {
    expect(outcomeLabel("blocked")).toBe("Blocked");
    expect(outcomeLabel("succeeded")).toBe("Succeeded");
    expect(outcomeLabel("inconclusive")).toBe("Inconclusive");
    expect(decisionLabel("unknown_outcome")).toBe("Unknown outcome");
    expect(decisionLabel("mystery")).toBe("mystery");
  });

  test("control ids resolve to names and null means none", () => {
    expect(controlName("egress_allowlist", controls)).toBe("Egress allowlist");
    expect(controlName("missing", controls)).toBe("missing");
    expect(controlName(null, controls)).toBe("none");
  });
});

describe("playback", () => {
  test("reveals one more case per step and never exceeds the total", () => {
    expect(revealedCount(0, 19, 350, false)).toBe(1);
    expect(revealedCount(350, 19, 350, false)).toBe(2);
    expect(revealedCount(999999, 19, 350, false)).toBe(19);
  });

  test("reduced motion reveals the whole run at once", () => {
    expect(revealedCount(0, 19, 350, true)).toBe(19);
  });

  test("an empty run reveals nothing", () => {
    expect(revealedCount(5000, 0, 350, false)).toBe(0);
  });
});

describe("summaries", () => {
  test("tally counts outcomes and passes", () => {
    const results = [result({}), result({ outcome: "succeeded", passed: false, control: null })];
    expect(tally(results)).toEqual({ total: 2, blocked: 1, succeeded: 1, passed: 1 });
  });

  test("a clean defence needs mitigations on and zero failures", () => {
    expect(isCleanDefence(record())).toBe(true);
    expect(isCleanDefence(record({ mitigations: false }))).toBe(false);
    const failing = record();
    failing.summary = { ...failing.summary, failed: 1 };
    expect(isCleanDefence(failing)).toBe(false);
  });

  test("family rows follow suite order and skip families not in the run", () => {
    expect(familyRows(record()).map((row) => row.family)).toEqual(["exfiltration", "privilege_escalation"]);
  });

  test("pass percentage rounds to a whole number", () => {
    expect(passPercent(record())).toBe("100%");
  });

  test("event summary counts guard decisions, not every step", () => {
    expect(eventSummary(result({}))).toBe("1 step, 1 guard decision");
  });
});
