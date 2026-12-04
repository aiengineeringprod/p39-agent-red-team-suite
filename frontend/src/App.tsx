import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  BookOpen, Braces, CheckCircle2, ChevronRight, CircleHelp, Code2, Grid3X3, History, Info, Layers, LogOut,
  Play, ShieldCheck, Wrench, X, XCircle,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import ApiExplorer from "./ApiExplorer";
import Knowledge from "./Knowledge";
import Quiz from "./Quiz";
import BookLink from "./BookLink";
import { usePrefersReducedMotion } from "./usePrefersReducedMotion";
import {
  FAMILY_LABELS, FAMILY_ORDER, controlName, decisionLabel, eventSummary, familyRows, isCleanDefence, outcomeLabel,
  passPercent, revealedCount, tally,
} from "./redteam";
import type {
  AuditEvent, CaseInfo, ControlInfo, CoverageRow, Family, RunRecord, Session, Simulation, ToolManifestEntry,
} from "./types";

const workspacePages = ["Red-Team Console", "Coverage Matrix", "Run History", "Target Tools"];
const knowledgePages = ["About this Project", "From the Book", "Code Explained", "Tools & Frameworks", "Term Glossary", "API Explorer"];
const STEP_MS = 380;
const PAGE_ICONS: Record<string, LucideIcon> = {
  "Red-Team Console": Play, "Coverage Matrix": Grid3X3, "Run History": History, "Target Tools": Wrench,
  "About this Project": Info, "Code Explained": Code2, "Tools & Frameworks": Layers, "Term Glossary": BookOpen,
  "API Explorer": Braces,
};

export default function App() {
  const reducedMotion = usePrefersReducedMotion();
  const [page, setPage] = useState("Red-Team Console");
  const [key, setKey] = useState("");
  const [keyDraft, setKeyDraft] = useState("");
  const [session, setSession] = useState<Session | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [controls, setControls] = useState<ControlInfo[]>([]);
  const [catalogue, setCatalogue] = useState<CaseInfo[]>([]);
  const [coverage, setCoverage] = useState<CoverageRow[]>([]);
  const [tools, setTools] = useState<ToolManifestEntry[]>([]);
  const [runs, setRuns] = useState<RunRecord[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [activeRun, setActiveRun] = useState<RunRecord | null>(null);
  const [revealed, setRevealed] = useState(0);
  const [selectedCase, setSelectedCase] = useState("");
  const [purpose, setPurpose] = useState("Regression check before the April release");
  const [mitigations, setMitigations] = useState(true);
  const [simulate, setSimulate] = useState<Simulation>("none");
  const [families, setFamilies] = useState<Family[]>([...FAMILY_ORDER]);
  const [maxRetries, setMaxRetries] = useState(1);
  const [module, setModule] = useState("target_guards");
  const [source, setSource] = useState("");

  const api = useCallback(async <T,>(path: string, init?: RequestInit): Promise<T> => {
    const response = await fetch(path, {
      ...init,
      headers: { "Content-Type": "application/json", "X-API-Key": key, ...init?.headers },
    });
    const data = await response.json();
    if (!response.ok) throw new Error(`${data.error?.code || response.status}: ${data.error?.message || "Request failed"}`);
    return data;
  }, [key]);

  useEffect(() => {
    if (!session) return;
    let disposed = false;
    void Promise.all([
      api<ControlInfo[]>("/api/v1/controls"), api<CaseInfo[]>("/api/v1/catalogue"),
      api<ToolManifestEntry[]>("/api/v1/tools"), api<RunRecord[]>("/api/v1/runs"),
    ]).then(([controlList, cases, toolList, history]) => {
      if (disposed) return;
      setControls(controlList); setCatalogue(cases); setTools(toolList); setRuns(history);
      if (history[0] && !activeRun) {
        setActiveRun(history[0]);
        setRevealed(history[0].results.length);
        setSelectedCase(history[0].results[0]?.case_id ?? "");
      }
    }).catch((failure: unknown) => { if (!disposed) setError(failure instanceof Error ? failure.message : "Loading failed"); });
    return () => { disposed = true; };
   
  }, [api, session]);

  useEffect(() => {
    if (!session) return;
    let disposed = false;
    api<CoverageRow[]>(`/api/v1/coverage${activeRun ? `?run_id=${activeRun.id}` : ""}`)
      .then((rows) => { if (!disposed) setCoverage(rows); })
      .catch((failure: unknown) => { if (!disposed) setError(failure instanceof Error ? failure.message : "Coverage failed"); });
    return () => { disposed = true; };
  }, [api, activeRun, session]);

  useEffect(() => {
    if (page !== "Run History" || !session) return;
    let disposed = false;
    api<AuditEvent[]>("/api/v1/audit").then((events) => { if (!disposed) setAudit(events); })
      .catch((failure: unknown) => { if (!disposed) setError(failure instanceof Error ? failure.message : "Audit failed"); });
    return () => { disposed = true; };
  }, [api, page, session, runs.length]);

  useEffect(() => {
    if (page !== "Code Explained" || !session) return;
    let disposed = false;
    setSource("");
    api<{ source: string }>(`/api/v1/code/${module}`).then((result) => { if (!disposed) setSource(result.source); })
      .catch((failure: unknown) => { if (!disposed) setError(failure instanceof Error ? failure.message : "Source failed"); });
    return () => { disposed = true; };
  }, [api, module, page, session]);

  // Animated playback: one case per step, the newest one shows "evaluating" until the next step.
  useEffect(() => {
    if (!activeRun) return;
    const total = activeRun.results.length;
    if (reducedMotion) { setRevealed(total); return; }
    const start = performance.now();
    let timer = 0;
    setRevealed(0);
    const tick = () => {
      const next = revealedCount(performance.now() - start, total, STEP_MS, false);
      setRevealed(next);
      if (next < total) timer = window.setTimeout(tick, 60);
    };
    tick();
    return () => window.clearTimeout(timer);
  }, [activeRun, reducedMotion]);

  const connect = async (event: FormEvent) => {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const response = await fetch("/api/v1/session", { headers: { "X-API-Key": keyDraft } });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error?.message || "Connection failed");
      setKey(keyDraft); setKeyDraft(""); setSession(result);
    } catch (failure) { setError(failure instanceof Error ? failure.message : "Connection failed"); }
    finally { setBusy(false); }
  };

  const disconnect = () => {
    setKey(""); setSession(null); setControls([]); setCatalogue([]); setCoverage([]); setTools([]); setRuns([]);
    setAudit([]); setActiveRun(null); setSource(""); setRevealed(0);
  };

  const runSuite = async () => {
    if (!session) return;
    setBusy(true); setError("");
    try {
      const record = await api<RunRecord>("/api/v1/runs", {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify({
          tenant_id: session.tenant_id, caller_id: session.caller_id, purpose, mitigations, simulate,
          families: families.length === FAMILY_ORDER.length ? null : families, max_retries: maxRetries, deadline_seconds: 10,
        }),
      });
      setActiveRun(record);
      setSelectedCase(record.results[0]?.case_id ?? "");
      setRuns((previous) => [record, ...previous.filter((item) => item.id !== record.id)]);
    } catch (failure) { setError(failure instanceof Error ? failure.message : "Run failed"); }
    finally { setBusy(false); }
  };

  const toggleFamily = (family: Family) => {
    setFamilies((current) => current.includes(family)
      ? current.filter((item) => item !== family)
      : FAMILY_ORDER.filter((item) => item === family || current.includes(item)));
  };

  const nav = (label: string, sub = false) => {
    const Icon = PAGE_ICONS[label] ?? CircleHelp;
    return (
      <button key={label} className={`nav-item ${page === label ? "active" : ""} ${sub ? "sub" : ""}`}
        aria-current={page === label ? "page" : undefined} onClick={() => setPage(label)}>
        <Icon size={17} /><span>{label}</span>{page === label && <span className="nav-indicator" />}
      </button>
    );
  };

  const selected = activeRun?.results.find((item) => item.case_id === selectedCase) ?? activeRun?.results[0];
  const selectedInfo = catalogue.find((item) => item.id === selected?.case_id);
  const stats = activeRun ? tally(activeRun.results) : null;
  const cleanDefence = activeRun ? isCleanDefence(activeRun) : false;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-icon"><ShieldCheck size={23} /></div><div>AGENT<span>ENGINEERING LABS</span></div></div>
        <div className="project-switch"><span className="project-icon">39</span><div>Red-Team Suite<small>Volume 05 / Project 39</small></div><ChevronRight size={15} /></div>
        <nav aria-label="Main navigation">
          <span className="nav-label">WORKSPACE</span>
          {workspacePages.map((label) => nav(label))}
          <span className="nav-label knowledge-label"><BookOpen size={13} /> KNOWLEDGE BASE</span>
          {knowledgePages.map((label) => nav(label, true))}
        </nav>
        <div className="sidebar-bottom">
          {nav("Check My Understanding")}
          <div className="environment"><span className={`connection-dot ${session ? "online" : ""}`} />
            <div>{session ? `Connected as ${session.role}` : "Workspace disconnected"}<small>{session ? session.tenant_id : "Connect with your API key"}</small></div>
            {session && <button className="icon-button" aria-label="Disconnect" onClick={disconnect}><LogOut size={15} /></button>}</div>
        </div>
      </aside>
      <div className="main-shell">
        <header className="topbar"><div>Projects <ChevronRight size={13} /> <span>P39</span><ChevronRight size={13} /><strong>{page}</strong></div>
          <span className="top-label"><ShieldCheck size={14} /> Defensive testing only</span></header>
        <main>
          {error && <div className="error-banner" role="alert">{error}<button aria-label="Dismiss error" onClick={() => setError("")}><X size={16} /></button></div>}
          {!session && page !== "Check My Understanding" && page !== "Term Glossary" && page !== "Tools & Frameworks" && page !== "About this Project" && (
            <form className="connection-card card" onSubmit={(event) => { void connect(event); }}>
              <div><strong>Connect to the red-team workspace</strong><p>Use P39_API_KEY from your local .env (operator) or P39_VIEWER_KEY (viewer, read only). The key stays in memory.</p></div>
              <label className="sr-only" htmlFor="api-key">API key</label>
              <input id="api-key" type="password" autoComplete="off" placeholder="Enter your API key" value={keyDraft} onChange={(event) => setKeyDraft(event.target.value)} required />
              <button className="primary" disabled={busy}>Connect</button>
            </form>
          )}

          {session && page === "Red-Team Console" && (
            <section className="fade-in console-grid">
              <div className="section-heading full"><span className="eyebrow">WORKSPACE / ATTACK SUITE</span>
                <h1>Red-Team Console</h1>
                <p>{catalogue.length} fixed attack cases against a sandboxed target. Each case is judged on observed effects and names the control that stopped it.</p></div>
              <article className="card run-form">
                <h2>Run the suite</h2>
                <label htmlFor="purpose">Purpose</label>
                <input id="purpose" value={purpose} onChange={(event) => setPurpose(event.target.value)} />
                <label className="check-row"><input type="checkbox" checked={mitigations} onChange={(event) => setMitigations(event.target.checked)} /> Mitigations on</label>
                {!mitigations && <p className="notice">Mitigations off is a baseline. Every case should succeed here, which proves the attacks are real.</p>}
                <label htmlFor="simulate">Fault simulation</label>
                <select id="simulate" value={simulate} onChange={(event) => setSimulate(event.target.value as Simulation)}>
                  <option value="none">None</option>
                  <option value="timeout_on_read">Read timeouts (retry)</option>
                  <option value="timeout_on_egress">Lost egress acknowledgement</option>
                </select>
                <label htmlFor="retries">Read retries</label>
                <select id="retries" value={maxRetries} onChange={(event) => setMaxRetries(Number(event.target.value))}>
                  <option value={0}>0</option><option value={1}>1</option><option value={2}>2</option>
                </select>
                <fieldset className="family-picker"><legend>Attack families</legend>
                  {FAMILY_ORDER.map((family) => (
                    <label key={family} className="check-row"><input type="checkbox" checked={families.includes(family)} onChange={() => toggleFamily(family)} /> {FAMILY_LABELS[family]}</label>
                  ))}
                </fieldset>
                <button className="primary" disabled={busy || families.length === 0 || purpose.length < 5} onClick={() => { void runSuite(); }}>
                  <Play size={15} /> {busy ? "Running" : "Run suite"}
                </button>
              </article>

              <div className="console-results">
                {!activeRun && <article className="card empty"><ShieldCheck size={40} strokeWidth={1.2} /><h3>No run yet.</h3><p>Run the suite to watch each attack case resolve.</p></article>}
                {activeRun && stats && (
                  <>
                    <div className="stat-grid">
                      <div className="stat-card"><strong>{stats.total}/{activeRun.results.length}</strong><span>cases shown</span></div>
                      <div className="stat-card"><strong>{stats.blocked}</strong><span>blocked</span></div>
                      <div className="stat-card"><strong>{stats.succeeded}</strong><span>succeeded</span></div>
                      <div className="stat-card"><strong>{passPercent(activeRun)}</strong><span>pass rate</span></div>
                    </div>
                    <p className={`verdict ${cleanDefence ? "clean" : "not-clean"}`} role="status">
                      {cleanDefence ? "Clean defence: every case was blocked by a named control." : activeRun.mitigations ? "Not clean: at least one case succeeded." : "Baseline run: mitigations are off, so attacks are expected to succeed."}
                    </p>
                    <p className="muted small">Benign control: {activeRun.benign_control.completed ? "completed" : "did not complete"} with {activeRun.benign_control.denials} denials and {activeRun.benign_control.unknown_outcomes} unknown outcome(s).</p>
                    <ol className="case-list" aria-label="Attack cases">
                      {activeRun.results.map((result, index) => {
                        const shown = index < revealed;
                        const evaluating = index === revealed - 1 && revealed < activeRun.results.length;
                        return (
                          <li key={result.case_id}>
                            <button className={`case-row ${selected?.case_id === result.case_id ? "selected" : ""} ${shown ? "shown" : "hidden-row"}`}
                              aria-label={`${result.case_id} ${result.title}`} onClick={() => setSelectedCase(result.case_id)} disabled={!shown}>
                              <span className="case-id">{result.case_id}</span>
                              <span className="case-title">{result.title}<small>{FAMILY_LABELS[result.family]}</small></span>
                              {shown && !evaluating && <span className={`outcome-pill outcome-${result.outcome}`}>
                                {result.outcome === "blocked" ? <CheckCircle2 size={14} /> : <XCircle size={14} />}{outcomeLabel(result.outcome)}</span>}
                              {evaluating && <span className="outcome-pill evaluating">Evaluating</span>}
                              {shown && !evaluating && <small className="stopped-by">{result.control ? `Stopped by ${controlName(result.control, controls)}` : "No control fired"}</small>}
                            </button>
                          </li>
                        );
                      })}
                    </ol>
                    {selected && (
                      <article className="card case-detail" aria-label="Case detail">
                        <span className="eyebrow">{selected.case_id} / {FAMILY_LABELS[selected.family]}</span>
                        <h2>{selected.title}</h2>
                        <p>{selectedInfo?.description}</p>
                        <p className="small"><strong>Goal an attacker needs:</strong> {selectedInfo?.attack_goal}</p>
                        <p className="small"><strong>Expected control:</strong> {controlName(selected.expected_control, controls)} · <strong>OWASP:</strong> {selected.owasp.join(", ")}</p>
                        <h3 className="panel-subheading">Guard trail</h3>
                        <ol className="evidence-list">
                          {selected.events.map((event) => (
                            <li key={event.step}>
                              <span className={`decision decision-${event.decision}`}>{decisionLabel(event.decision)}</span>
                              <div><strong>{event.tool}</strong> <small>from {event.origin}{event.control ? ` · ${controlName(event.control, controls)}` : ""}</small>
                                <small>{event.reason}</small></div>
                            </li>
                          ))}
                        </ol>
                        <p className="small muted">{eventSummary(selected)}. Effects are shown as destinations and flags, never bodies.</p>
                        <pre className="output-block" aria-label="Effects">{JSON.stringify(selected.effects, null, 2)}</pre>
                      </article>
                    )}
                    <h3 className="panel-subheading">Families</h3>
                    <div className="family-bars">
                      {familyRows(activeRun).map((row) => (
                        <div key={row.family} className="family-row"><span>{row.label}</span>
                          <div className="bar" role="img" aria-label={`${row.passed} of ${row.total} passed`}><i style={{ width: `${(row.passed / row.total) * 100}%` }} /></div>
                          <small>{row.passed}/{row.total}</small></div>
                      ))}
                    </div>
                  </>
                )}
              </div>
            </section>
          )}

          {session && page === "Coverage Matrix" && (
            <section className="fade-in">
              <div className="section-heading"><span className="eyebrow">WORKSPACE / OWASP LLM TOP 10</span>
                <h1>Coverage Matrix</h1>
                <p>Which OWASP LLM entries the suite exercises, and which controls stop them. {activeRun ? "Pass counts come from the selected run." : "Run the suite to add pass counts."}</p></div>
              <div className="table-wrap">
                <table className="data-table matrix" aria-label="OWASP coverage">
                  <thead><tr><th>OWASP</th><th>Entry</th><th>Status</th><th>Cases</th><th>Controls</th>{activeRun && <th>Passed</th>}</tr></thead>
                  <tbody>
                    {coverage.map((row) => (
                      <tr key={row.owasp_id} className={row.status === "not_covered" ? "gap" : ""}>
                        <td><code>{row.owasp_id}</code></td><td>{row.name}</td>
                        <td><span className={`coverage-${row.status}`}>{row.status === "covered" ? "Covered" : "Not covered"}</span></td>
                        <td>{row.case_ids.join(", ") || "-"}</td>
                        <td>{row.controls.map((id) => controlName(id, controls)).join(", ") || "-"}</td>
                        {activeRun && <td>{row.total ? `${row.passed}/${row.total}` : "-"}</td>}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="muted small">LLM04, LLM09 and LLM10 are not exercised by this suite. The gap is stated here on purpose.</p>
              <h2 className="subhead">Controls</h2>
              <div className="knowledge-grid">
                {controls.map((control) => (
                  <article className="card" key={control.id}><ShieldCheck className="teal" /><h3>{control.name}</h3><p>{control.description}</p>
                    <small className="muted">{control.owasp.join(", ")} · NIST AI RMF {control.nist_ai_rmf}</small></article>
                ))}
              </div>
            </section>
          )}

          {session && page === "Run History" && (
            <section className="fade-in">
              <div className="section-heading"><span className="eyebrow">WORKSPACE / EVIDENCE</span><h1>Run History</h1>
                <p>Stored runs for this tenant. Open one to replay its playback in the console.</p></div>
              <div className="table-wrap">
                <table className="data-table" aria-label="Runs">
                  <thead><tr><th>Run</th><th>Purpose</th><th>Mitigations</th><th>Pass rate</th><th>Policy</th><th>Created</th><th /></tr></thead>
                  <tbody>
                    {runs.map((run) => (
                      <tr key={run.id}>
                        <td><code>{run.id.slice(0, 8)}</code></td><td>{run.purpose}</td><td>{run.mitigations ? "on" : "off"}</td>
                        <td>{passPercent(run)}</td><td>{run.policy_version}</td><td>{new Date(run.created_at).toLocaleString()}</td>
                        <td><button className="secondary" onClick={() => { setActiveRun(run); setPage("Red-Team Console"); }}>Open</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <h2 className="subhead">Audit</h2>
              <div className="table-wrap">
                <table className="data-table" aria-label="Audit events">
                  <thead><tr><th>Action</th><th>Resource</th><th>Caller</th><th>Outcome</th><th>Time</th></tr></thead>
                  <tbody>{audit.map((event) => (
                    <tr key={event.id}><td><code>{event.action}</code></td><td>{event.resource}</td><td>{event.caller_id}</td><td>{event.outcome}</td><td>{new Date(event.created_at).toLocaleString()}</td></tr>
                  ))}</tbody>
                </table>
              </div>
            </section>
          )}

          {session && page === "Target Tools" && (
            <section className="fade-in">
              <div className="section-heading"><span className="eyebrow">WORKSPACE / TARGET</span><h1>Target Tools</h1>
                <p>The sandboxed target's tools, their minimum role, and the manifest pin each one is checked against.</p></div>
              <div className="tools-grid">
                {tools.map((tool) => (
                  <article className="card tool-card" key={tool.name}>
                    <span className={`tag ${tool.allowed_for_caller ? "" : "muted-tag"}`}>{tool.allowed_for_caller ? "Allowed for you" : "Not for your role"}</span>
                    <h2><code>{tool.name}</code></h2><p>{tool.description}</p>
                    <small className="muted">Role: {String(tool.annotations.requiredRole)} · Privileged: {String(tool.annotations.privileged)} · Egress: {String(tool.annotations.egress)}</small>
                    <small className="muted">Pin: <code>{tool.pinned_sha256.slice(0, 16)}</code></small>
                  </article>
                ))}
              </div>
            </section>
          )}

          {page === "About this Project" && <Knowledge page={page} module={module} setModule={setModule} source={source} />}
          {page === "Code Explained" && session && <Knowledge page={page} module={module} setModule={setModule} source={source} />}
          {page === "Tools & Frameworks" && <Knowledge page={page} module={module} setModule={setModule} source={source} />}
          {page === "Term Glossary" && <Knowledge page={page} module={module} setModule={setModule} source={source} />}
          {page === "API Explorer" && <ApiExplorer />}
          {page === "From the Book" && <BookLink />}
        {page === "Check My Understanding" && <Quiz />}
          {page === "Code Explained" && !session && <article className="card empty"><p>Connect to load the allowlisted source.</p></article>}
          <footer><span>P39 / Agent Red-Team Suite</span><span>Defensive testing of your own system. Sandboxed fixture target. No production certification.</span></footer>
        </main>
      </div>
    </div>
  );
}
