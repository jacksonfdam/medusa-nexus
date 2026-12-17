// ── auto-wired ES-module imports ──
import { $, escapeHtml, h } from "./01-core.js";
import { bindProjectTabActions, projectTabs } from "./04a-project-views.js";
import { agentRunView, mountAgentRun } from "./18-agent-run-panel.js";

/* ═══════════════════════════════════════════════════════════════════════════
 *  PROJECT SUB-VIEW — Agent assessments
 *
 *  What connected AI agents concluded about the findings, with their evidence
 *  and mitigation. Read-only on purpose: agents write (MCP `submit_assessment`),
 *  humans read. An opinion sits BESIDE the tool result — it never changes a
 *  severity or hides a finding, and `false-positive` is a label, not a delete.
 *
 *  Everything an agent or an APK wrote reaches the DOM through escapeHtml().
 * ═══════════════════════════════════════════════════════════════════════════ */

const VERDICT_META = {
    "confirmed-by-source": { color: "var(--acid)",     label: "CONFIRMED-BY-SOURCE" },
    "likely":              { color: "var(--cyan)",     label: "LIKELY" },
    "false-positive":      { color: "var(--sev-low)",  label: "FALSE-POSITIVE" },
    "needs-human":         { color: "var(--sev-med)",  label: "NEEDS-HUMAN" },
};
const SEV_CLASS = { critical: "crit", high: "high", medium: "med", low: "low", info: "info" };
const KIND_LABEL = {
    assess_finding: "ASSESS",
    attack_component: "ATTACK",
    corroborate_agent_finding: "CORROBORATE",
    decompile_native: "DECOMPILE",
};
const NOWRAP = "white-space:nowrap";
const PRE = "background:var(--bg-panel);border:1px solid var(--border);border-radius:2px;padding:8px;overflow:auto;max-height:200px;margin:0";


function view_project_assess(ctx) {
    const id = ctx.params.id;
    if (!id) { location.hash = "#/projects"; return ""; }
    return h`
    <div class="main">
      <div class="muted small uppercase">🔱 NEXUS / ${escapeHtml(id)} / assess</div>
      ${projectTabs(id, "assess")}

      <section class="panel accent">
        <div class="panel-head" style="color:var(--acid)">// AGENT ASSESSMENTS</div>
        <div class="panel-body col">
          <div class="row" style="gap:8px;flex-wrap:wrap;align-items:center">
            <span id="asm-summary" class="muted small"></span>
            <span class="grow"></span>
            <a class="btn" id="asm-sarif" href="/v1/projects/${encodeURIComponent(id)}/export/sarif" download style="${NOWRAP}">[ EXPORT SARIF ]</a>
          </div>
          <div class="muted small">Opinions from connected agents. They sit beside the tool results and never change a
            severity or hide a finding. Agents write with <code>submit_assessment</code>; this tab only reads.</div>
        </div>
      </section>

      ${agentRunView()}

      <section class="panel">
        <div class="panel-head">// NEXT ACTIONS</div>
        <div class="panel-body col" id="asm-next"><span class="muted small uppercase">loading…</span></div>
      </section>

      <div id="asm-list" class="col" style="gap:10px"></div>
    </div>`;
}


async function _json(url) {
    const r = await fetch(url, { cache: "no-store" });
    if (!r.ok) throw new Error(`${url} → ${r.status}`);
    return r.json();
}

function verdictChip(v) {
    const m = VERDICT_META[v] || { color: "var(--fg)", label: String(v || "").toUpperCase() };
    return `<span class="chip" style="${NOWRAP};color:${m.color};border-color:${m.color}">${escapeHtml(m.label)}</span>`;
}

function sevChip(sev) {
    return `<span class="chip ${SEV_CLASS[sev] || "info"}" style="${NOWRAP}">${escapeHtml(String(sev || "").toUpperCase())}</span>`;
}

function block(label, text, accent) {
    if (!text) return "";
    const border = accent ? `border-left:2px solid var(--acid);padding-left:10px` : "";
    return `<div style="${border}">
        <div class="t-mono" style="font-size:11px;color:${accent ? "var(--acid)" : "var(--muted)"}">${label}</div>
        <pre style="${PRE}"><code>${escapeHtml(text)}</code></pre>
      </div>`;
}

function assessmentCard(a, toolSeverity) {
    const opinion = a.severity_opinion
        ? `<span class="muted small" style="${NOWRAP}">tool: ${escapeHtml(toolSeverity || "?")} · opinion: ${escapeHtml(a.severity_opinion)}</span>`
        : "";
    return `
      <div class="col" style="gap:6px;border-top:1px solid var(--border);padding-top:8px">
        <div class="row" style="gap:8px;flex-wrap:wrap;align-items:center">
          <code style="${NOWRAP}">${escapeHtml(a.author)}</code>
          ${verdictChip(a.verdict)}
          <span class="muted small" style="${NOWRAP}">${Math.round((a.confidence || 0) * 100)}% sure</span>
          ${opinion}
        </div>
        ${block("EVIDENCE", a.evidence)}
        ${block("COUNTER-EVIDENCE", a.counter_evidence)}
        ${block("MITIGATION", a.mitigation, true)}
      </div>`;
}

function statusChips(st) {
    const head = st && st.headline ? verdictChip(st.headline) : "";
    const disputed = st && st.disputed
        ? `<span class="chip high" style="${NOWRAP}">DISPUTED</span>` : "";
    return `${head}${disputed}`;
}

function findingPanel({ id, title, severity, badge, statusHtml, cards }) {
    // Chips live in the body, not the panel head: some themes (chaos-feed) paint the head
    // as an inverted bar and the severity chips lose their contrast there.
    return `
      <section class="panel">
        <div class="panel-head"><code style="${NOWRAP}">${escapeHtml(id)}</code></div>
        <div class="panel-body col" style="gap:8px">
          <div class="row" style="gap:8px;flex-wrap:wrap;align-items:center">
            ${sevChip(severity)}
            <span style="font-weight:700">${escapeHtml(title || "")}</span>
            <span class="grow"></span>
            <span class="chip info" style="${NOWRAP}">${badge}</span>
            ${statusHtml}
          </div>
          ${cards}
        </div>
      </section>`;
}


function renderNext(next) {
    const box = $("#asm-next");
    if (!box) return;
    const actions = next.actions || [];
    if (!actions.length) {
        box.innerHTML = `<span class="muted small uppercase">queue empty — nothing left for an agent to do</span>`;
        return;
    }
    box.innerHTML = actions.map((a) => `
      <div class="row" style="gap:8px;flex-wrap:wrap;align-items:center">
        <span class="chip info" style="${NOWRAP}">${escapeHtml(KIND_LABEL[a.kind] || a.kind)}</span>
        <code style="${NOWRAP}">${escapeHtml(a.target)}</code>
        <span class="muted small">${escapeHtml(a.reason)}</span>
        <span class="grow"></span>
        <code class="muted small" style="${NOWRAP}">${escapeHtml(a.tool)}</code>
      </div>`).join("");
}

function renderAssessments(asm, findings) {
    const byId = new Map(findings.map((f) => [f.id, f]));
    const byAsm = new Map((asm.assessments || []).map((a) => [a.id, a]));
    const statuses = asm.statuses || {};
    const agentIds = new Set((asm.agent_findings || []).map((f) => f.id));

    const summary = $("#asm-summary");
    if (summary) {
        const disputed = Object.values(statuses).filter((s) => s.disputed).length;
        summary.textContent = `${asm.count || 0} assessment(s) · ${Object.keys(statuses).length} finding(s) assessed`
            + (disputed ? ` · ${disputed} disputed` : "")
            + ((asm.agent_findings || []).length ? ` · ${asm.agent_findings.length} agent-proposed` : "");
    }

    const parts = [];
    for (const [fid, st] of Object.entries(statuses)) {
        if (agentIds.has(fid)) continue;
        const f = byId.get(fid) || { id: fid, title: "(finding not in the current scan)", severity: "info" };
        const cards = (st.latest || []).map((aid) => byAsm.get(aid)).filter(Boolean)
            .map((a) => assessmentCard(a, f.severity)).join("");
        parts.push(findingPanel({
            id: fid, title: f.title, severity: f.severity,
            badge: "AGENT-ASSESSED", statusHtml: statusChips(st), cards,
        }));
    }

    const proposed = asm.agent_findings || [];
    if (proposed.length) {
        parts.push(`<div class="t-mono" style="color:var(--sev-med);font-size:12px">// AGENT-PROPOSED · NEEDS PROOF</div>`);
        for (const f of proposed) {
            const st = statuses[f.id];
            const cards = (st ? st.latest : []).map((aid) => byAsm.get(aid)).filter(Boolean)
                .map((a) => assessmentCard(a, f.severity)).join("");
            const body = `${block("DESCRIPTION", f.description)}${block("EVIDENCE", f.evidence)}${cards}`;
            parts.push(findingPanel({
                id: f.id, title: f.title, severity: f.severity,
                badge: "NEEDS PROOF", statusHtml: statusChips(st), cards: body,
            }));
        }
    }

    const orphaned = asm.orphaned || [];
    if (orphaned.length) {
        parts.push(`<div class="t-mono" style="color:var(--muted);font-size:12px">// ORPHANED · their finding is gone (a rescan replaces finding ids)</div>`);
        parts.push(`<section class="panel"><div class="panel-body col" style="gap:8px">${
            orphaned.map((a) => `<div class="muted small">on <code>${escapeHtml(a.finding_id)}</code></div>${assessmentCard(a, "")}`).join("")
        }</div></section>`);
    }

    const list = $("#asm-list");
    if (!list) return;
    list.innerHTML = parts.length
        ? parts.join("")
        : `<div class="empty-state"><span class="muted small uppercase">no assessments yet — connect an agent and run the audit_project prompt</span></div>`;
}


async function mount_project_assess(ctx) {
    bindProjectTabActions();
    const id = ctx.params.id;
    if (!id) return;
    const base = `/v1/projects/${encodeURIComponent(id)}`;
    mountAgentRun(id);
    try {
        const [asm, next] = await Promise.all([
            _json(`${base}/assessments`),
            _json(`${base}/next-actions`),
        ]);
        renderNext(next);
        // titles/severities come with the payload: they cover dynamic-result findings too
        renderAssessments(asm, Object.entries(asm.findings || {}).map(([fid, f]) => ({ id: fid, ...f })));
    } catch (_) {
        const list = $("#asm-list");
        if (list) list.innerHTML = `<div class="chip high">assessments unreachable</div>`;
    }
}


export { mount_project_assess, view_project_assess };
