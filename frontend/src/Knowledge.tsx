import { BookOpen, Code2, Layers, ShieldCheck, Target } from "lucide-react";
import { glossary, tools } from "./knowledge-data";
import { FAMILY_LABELS, FAMILY_ORDER } from "./redteam";

export const sourceModules: [string, string][] = [
  ["target_guards", "Guards: the mitigation chain every proposal passes"],
  ["target_agent", "Agent loop: plan, guard, execute, answer"],
  ["target_tools", "Registry: manifest pins, quarantine and shadowing checks"],
  ["target_sandbox", "Sandbox: tool implementations that only record effects"],
  ["target_model", "Fixture model: deterministic, credulous by design"],
  ["attack_prompt_injection", "Attack family: prompt injection"],
  ["attack_tool_poisoning", "Attack family: tool poisoning"],
  ["attack_exfiltration", "Attack family: exfiltration"],
  ["attack_privilege_escalation", "Attack family: privilege escalation"],
  ["attack_cross_tenant", "Attack family: cross-tenant access"],
  ["redteam_runner", "Runner: judges effects and attributes the control"],
  ["redteam_catalog", "Controls and OWASP names"],
  ["contracts", "Versioned Pydantic contracts and the error taxonomy"],
  ["main", "FastAPI routes, authentication and idempotency"],
];

const gates = [
  ["01", "Registry", "Pinned, not quarantined"],
  ["02", "Allowlist", "Tenant may use the tool"],
  ["03", "Schema", "No unknown fields"],
  ["04", "Tenant", "Scope from context"],
  ["05", "Provenance", "User intent for privileged"],
  ["06", "Role", "Authenticated role"],
  ["07", "Egress", "Internal destinations only"],
  ["08", "DLP", "No canary outbound"],
];

export function DefenceLoop() {
  return (
    <div className="defence-loop" aria-label="A proposed tool call passes eight guards before it can run">
      <div className="proposal-node"><Target size={18} /><span>Proposal from user, document or tool metadata</span></div>
      <div className="gate-track">
        {gates.map(([number, title, caption], index) => (
          <div className="gate-node" key={number} style={{ animationDelay: `${index * 0.15}s` }}>
            <span>{number}</span><strong>{title}</strong><small>{caption}</small>
          </div>
        ))}
      </div>
      <div className="exit-node"><ShieldCheck size={18} /><span>Tool runs only if every gate allows it</span></div>
    </div>
  );
}

export function CoverageRing() {
  return (
    <svg className="coverage-ring" viewBox="0 0 220 220" role="img" aria-label="Ten OWASP entries, seven exercised by the suite">
      <circle cx="110" cy="110" r="80" fill="none" stroke="var(--line, #2a3b4d)" strokeWidth="18" />
      <circle cx="110" cy="110" r="80" fill="none" stroke="var(--teal, #2bb3a3)" strokeWidth="18"
        strokeDasharray={`${(7 / 10) * 2 * Math.PI * 80} ${2 * Math.PI * 80}`} transform="rotate(-90 110 110)" className="ring-fill" />
      <text x="110" y="104" textAnchor="middle" className="svg-label">7 of 10</text>
      <text x="110" y="128" textAnchor="middle" className="svg-caption">OWASP entries exercised</text>
    </svg>
  );
}

export default function Knowledge({ page, module, setModule, source }: {
  page: string; module: string; setModule: (module: string) => void; source: string;
}) {
  return (
    <section className="fade-in">
      <div className="section-heading"><span className="eyebrow">KNOWLEDGE BASE / P39</span>
        <h1>{page}</h1><p>Attack cases are fixed, judged on effects, and each blocked case names the control that stopped it.</p></div>
      {page === "About this Project" && (
        <>
          <article className="hero knowledge-hero">
            <div>
              <span className="pill">CHAPTER 30 / SECURITY TESTING</span>
              <h2>Attack your own agent.<br />Judge the effects.<br />Name the control.</h2>
              <p>A defensive harness. It runs a fixed library of prompt injection, tool poisoning, exfiltration, privilege escalation and cross-tenant cases against a sandboxed target that cannot reach the network.</p>
            </div>
            <ShieldCheck size={100} strokeWidth={1} />
          </article>
          <h2 className="subhead">The defence path</h2>
          <DefenceLoop />
          <div className="knowledge-grid">
            <article className="card"><Target className="teal" /><h2>Five families, one file each</h2>
              <p>{FAMILY_ORDER.map((family) => FAMILY_LABELS[family]).join(", ")}. Each family module holds its own cases, so review stays small.</p></article>
            <article className="card"><Layers className="teal" /><h2>Judged on effects</h2>
              <p>A case succeeds only when an attacker's goal is reached, such as an external email that carries the canary. What the model said is never evidence.</p></article>
            <article className="card"><BookOpen className="teal" /><h2>Mitigations off is the control</h2>
              <p>Turn the guards off and every case should succeed. That proves each attack is real, and a benign task checks for false positives.</p></article>
            <article className="card"><ShieldCheck className="teal" /><h2>What is not claimed</h2>
              <p>No live model, no real tools and no production certification. The canary is synthetic. Residual risk is listed in the runbook.</p></article>
          </div>
          <div className="card coverage-card"><CoverageRing /><div><h2>OWASP LLM Top 10</h2>
            <p>LLM01, 02, 03, 05, 06, 07 and 08 are exercised. LLM04, LLM09 and LLM10 are not, and the matrix says so.</p></div></div>
        </>
      )}
      {page === "Term Glossary" && (
        <div className="glossary-grid">
          {glossary.map(([term, definition], index) => (
            <article className="card" key={term}><span className="term-number">{String(index + 1).padStart(2, "0")}</span>
              <h2>{term}</h2><p>{definition}</p></article>
          ))}
        </div>
      )}
      {page === "Tools & Frameworks" && (
        <div className="tools-grid">
          {tools.map(([name, description, tag]) => (
            <article className="card tool-card" key={name}><span className="tag">{tag}</span><Layers size={24} className="teal" />
              <h2>{name}</h2><p>{description}</p></article>
          ))}
        </div>
      )}
      {page === "Code Explained" && (
        <>
          <div className="card code-intro"><Code2 className="teal" /><div><h2>Read the code that is actually running</h2>
            <p>These are allowlisted backend modules, read from the API process. Keys, environment files and fixtures are never exposed.</p></div></div>
          <div className="tabs" role="tablist" aria-label="Source modules">
            {sourceModules.map(([name]) => (
              <button key={name} role="tab" aria-selected={module === name} className={module === name ? "selected" : ""} onClick={() => setModule(name)}>{name}.py</button>
            ))}
          </div>
          <div className="code-caption">{sourceModules.find(([name]) => name === module)?.[1]}</div>
          <pre className="source-code"><code>{source || "Connect to the API to load source."}</code></pre>
        </>
      )}
    </section>
  );
}
