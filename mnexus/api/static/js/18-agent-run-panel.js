// ── auto-wired ES-module imports ──
import { $, escapeHtml, h, pollingScope } from "./01-core.js";

/* ═══════════════════════════════════════════════════════════════════════════
 *  BLOCK — RUN AGENT (ASSESS tab)
 *
 *  Starts the in-Nexus audit loop for one project and shows it live. The loop is
 *  read/nav/plan only and bounded by steps, minutes, tokens and cost; this block
 *  only starts, watches and stops it. Models and APKs write strings that land
 *  here, so every one of them goes through escapeHtml().
 * ═══════════════════════════════════════════════════════════════════════════ */

const NOWRAP = "white-space:nowrap";
const TAIL = 50;

function agentRunView() {
    return h`
      <section class="panel accent">
        <div class="panel-head" style="color:var(--acid)">// RUN AGENT</div>
        <div class="panel-body col" style="gap:10px">
          <div class="row" style="gap:8px;flex-wrap:wrap;align-items:center">
            <span class="chip" id="agt-who" style="${NOWRAP}">…</span>
            <span class="chip" id="agt-priv" style="${NOWRAP}"></span>
          </div>
          <div class="row" style="gap:8px;flex-wrap:wrap;align-items:center">
            <button class="btn small" id="agt-run" style="${NOWRAP}">[ RUN AGENT ]</button>
            <button class="btn small" id="agt-stop" style="${NOWRAP};display:none">[ STOP ]</button>
            <a class="btn small" href="#/llm" style="${NOWRAP}">[ LLM.CFG ]</a>
          </div>
          <div class="muted small" id="agt-why"></div>
          <div class="small" id="agt-status"></div>
          <div class="muted small" id="agt-note"></div>
          <div id="agt-events" class="col" style="gap:2px;max-height:260px;overflow:auto"></div>
        </div>
      </section>`;
}

async function api(method, url) {
    try {
        const r = await fetch(url, { method, cache: "no-store" });
        let data = null;
        try { data = await r.json(); } catch (_) { /* not JSON */ }
        return { ok: r.ok, status: r.status, data };
    } catch (_) {
        return { ok: false, status: 0, data: null };
    }
}

function money(v) { return v == null ? "cost unknown" : `$${Number(v).toFixed(4)}`; }

function eventLine(e) {
    const kind = escapeHtml(String(e.kind ?? "?"));
    let detail = e.name || e.reason || e.detail || e.text || "";
    if (e.kind === "assistant") detail = e.text || (e.tool_calls || []).join(", ");
    if (e.kind === "tool_result" && e.name) detail = `${e.name} ${e.ok ? "ok" : "fail"} ${String(e.text || "").slice(0, 140)}`;
    if (e.kind === "system") detail = "playbook loaded";
    return `<div class="small" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(String(detail).slice(0, 400))}">`
        + `<span class="muted">${kind}</span> ${escapeHtml(String(detail).slice(0, 220))}</div>`;
}

async function mountAgentRun(projectId) {
    if (!$("#agt-run")) return;
    const base = `/v1/projects/${encodeURIComponent(projectId)}/agent`;
    const state = { runId: null, running: false, events: [] };

    const cfg = await api("GET", "/v1/llm/config");
    const c = cfg.data?.config;
    const armed = !!(cfg.ok && c?.agent_enabled);
    if (cfg.ok && c) {
        const third = cfg.data.privacy_group !== "local";
        $("#agt-who").textContent = `AGENT · ${c.provider} · ${c.model || "no model"}`;
        $("#agt-priv").textContent = third ? "THIRD PARTY" : "LOCAL";
        $("#agt-priv").className = `chip ${third ? "high" : ""}`;
        if (cfg.data.price && !cfg.data.price.known) $("#agt-note").textContent = cfg.data.price.note;
    } else {
        $("#agt-who").textContent = "LLM manager unreachable";
    }
    $("#agt-run").disabled = !armed;
    $("#agt-why").innerHTML = armed ? ""
        : `Not armed: open <a href="#/llm">LLM.CFG</a>, run TEST MODEL, then switch the agent on.`;

    const paint = (rec) => {
        const status = $("#agt-status");
        if (!status || !rec) return;
        const tokens = (rec.input_tokens || 0) + (rec.output_tokens || 0);
        const reason = rec.status === "running" ? "running" : (rec.stop_reason || "finished");
        status.innerHTML = `<b style="${NOWRAP}">${escapeHtml(reason)}</b> · step ${Number(rec.steps || 0)}`
            + ` · ${tokens} tokens · ${escapeHtml(money(rec.cost_usd))}`;
        if (rec.cost_note) $("#agt-note").textContent = rec.cost_note;
        $("#agt-events").innerHTML = state.events.slice(-TAIL).map(eventLine).join("");
        state.running = rec.status === "running";
        $("#agt-stop").style.display = state.running ? "" : "none";
        $("#agt-run").disabled = !armed || state.running;
    };

    const tick = async () => {
        if (!state.runId || !$("#agt-status")) return;
        const r = await api("GET", `${base}/runs/${encodeURIComponent(state.runId)}?after=${state.events.length}`);
        if (!r.ok || !r.data) return;
        state.events = state.events.concat(r.data.events || []);
        paint(r.data);
    };
    pollingScope(tick, 2000);

    $("#agt-run").addEventListener("click", async () => {
        $("#agt-why").textContent = "";
        const r = await api("POST", `${base}/run`);
        if (!r.ok) { $("#agt-why").textContent = String(r.data?.detail || `HTTP ${r.status}`); return; }
        state.runId = r.data.run_id;
        state.events = [];
        if (r.data.cost_note) $("#agt-note").textContent = r.data.cost_note;
        await tick();
    });
    $("#agt-stop").addEventListener("click", async () => {
        if (state.runId) await api("POST", `${base}/runs/${encodeURIComponent(state.runId)}/cancel`);
    });

    const prior = await api("GET", `${base}/runs`);
    const latest = prior.data?.runs?.[0];
    if (latest) { state.runId = latest.run_id; await tick(); }
}

export { agentRunView, mountAgentRun };
