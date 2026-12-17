// ── auto-wired ES-module imports ──
import { $, escapeHtml, h, sectionHeader } from "./01-core.js";

/* ═══════════════════════════════════════════════════════════════════════════
 *  SCREEN — LLM.CFG
 *
 *  Which model the in-Nexus agent talks to, and what that costs in privacy.
 *  Local providers are the default. A third-party provider sends the analysed
 *  app's text to a stranger, so saving one needs a one-time, named yes.
 *  Keys never pass through here: the panel only shows "key set / missing".
 *  Every string that came from a provider goes through escapeHtml.
 * ═══════════════════════════════════════════════════════════════════════════ */

const NOWRAP = "white-space:nowrap";
const st = { view: null, models: null, tested: null };

function view_llm() {
    return h`
    <div class="main">
      ${sectionHeader("L", "29 // SHELL", "LLM.CFG")}

      <section class="panel accent">
        <div class="panel-head" style="color:var(--acid)">// LLM.CFG</div>
        <div class="panel-body col" style="gap:12px">
          <div class="row" style="gap:8px;flex-wrap:wrap;align-items:center">
            <span class="chip" id="llm-badge" style="${NOWRAP}">…</span>
            <button class="btn small" id="llm-test" style="${NOWRAP}">[ TEST MODEL ]</button>
            <button class="btn small" id="llm-save" style="${NOWRAP}">[ SAVE ]</button>
          </div>
          <label class="col" style="gap:4px"><span class="t-mono" style="letter-spacing:2px">PROVIDER</span>
            <select id="llm-provider"></select></label>
          <label class="col" style="gap:4px;display:none" id="llm-url-row"><span class="t-mono" style="letter-spacing:2px">BASE URL</span>
            <input id="llm-url" type="text" placeholder="http://localhost:11434" autocomplete="off"></label>
          <label class="col" style="gap:4px"><span class="t-mono" style="letter-spacing:2px">MODEL</span>
            <input id="llm-model" type="text" autocomplete="off" spellcheck="false"></label>
          <div class="row" style="gap:6px;flex-wrap:wrap;align-items:center" id="llm-chips"></div>
          <div class="muted small" id="llm-pull"></div>
          <div class="muted small" id="llm-privacy"></div>
          <div class="muted small" id="llm-key"></div>
          <div id="llm-confirm"></div>
          <div class="muted small" id="llm-msg"></div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head">// AGENT ASSESSMENT</div>
        <div class="panel-body col" style="gap:10px">
          <label class="row" style="gap:12px;align-items:center">
            <input type="checkbox" id="llm-agent" style="accent-color:var(--acid);width:18px;height:18px">
            <span class="col" style="gap:2px">
              <span class="t-mono" style="letter-spacing:2px;${NOWRAP}">AGENT ASSESSMENT</span>
              <span class="muted small" id="llm-agent-why"></span>
            </span>
          </label>
          <div class="row" style="gap:12px;flex-wrap:wrap">
            <label class="col" style="gap:4px"><span class="muted small">MAX STEPS</span><input id="llm-steps" type="number" min="1" max="200" style="width:90px"></label>
            <label class="col" style="gap:4px"><span class="muted small">MAX MINUTES</span><input id="llm-minutes" type="number" min="1" max="240" style="width:90px"></label>
            <label class="col" style="gap:4px"><span class="muted small">MAX TOKENS</span><input id="llm-tokens" type="number" min="1000" max="5000000" style="width:120px"></label>
          </div>
          <div class="muted small">The loop itself ships in a later release; this switch only arms it.</div>
        </div>
      </section>
    </div>`;
}

async function api(method, path, body) {
    const r = await fetch(path, {
        method, cache: "no-store",
        headers: body ? { "Content-Type": "application/json" } : undefined,
        body: body ? JSON.stringify(body) : undefined,
    });
    let data = null;
    try { data = await r.json(); } catch (_) { /* non-JSON error page */ }
    return { ok: r.ok, status: r.status, data };
}

function spec(id) { return st.view.providers.find((p) => p.id === id); }
function selected() { return $("#llm-provider").value; }

function say(text, bad = false) {
    const el = $("#llm-msg");
    if (el) el.innerHTML = `<span style="color:${bad ? "var(--sev-crit)" : "var(--acid)"}">${escapeHtml(String(text))}</span>`;
}

function stampOk() {
    const t = st.tested;
    return !!(t && t.ok && t.provider === selected() && t.model === $("#llm-model").value.trim());
}

function renderBadge() {
    const t = st.tested, model = $("#llm-model").value.trim();
    const same = t && t.provider === selected() && t.model === model;
    const [txt, col] = !same ? ["UNTESTED", "var(--muted)"] : t.ok ? ["OK", "var(--acid)"] : ["FAILED", "var(--sev-crit)"];
    const label = `${selected()} · ${model || "no model"}`.toUpperCase();
    $("#llm-badge").innerHTML = `${escapeHtml(label)} · <span style="color:${col}">${txt}</span>`;
    const agent = $("#llm-agent"), why = $("#llm-agent-why");
    agent.disabled = !stampOk();
    if (agent.disabled) agent.checked = false;
    why.textContent = stampOk() ? "This model passed a real tool-call round trip."
        : "Run TEST MODEL first: the agent needs a model that can call tools.";
}

function remoteUrl(s) {
    const raw = $("#llm-url").value.trim();
    if (s.group !== "local" || !raw) return false;
    try {
        const host = new URL(raw).hostname.replace(/^\[|\]$/g, "");
        return !(host === "localhost" || host === "::1" || /^127\./.test(host));
    } catch (_) { return true; }
}

function renderProvider() {
    const s = spec(selected());
    const remote = remoteUrl(s);
    const third = s.group !== "local" || remote;
    const note = remote ? "This endpoint is not on this machine: finding text, decompiled source and manifest strings of the analysed app are sent to it."
        : s.privacy;
    $("#llm-privacy").innerHTML = `<b style="${NOWRAP}">${third ? "THIRD PARTY" : "LOCAL"}</b> — ${escapeHtml(note)}`;
    const k = s.key;
    $("#llm-key").innerHTML = s.key.env
        ? `API key: <b>${k.set ? `set (${escapeHtml(k.source)})` : "missing"}</b> <span class="muted">— export <code>${escapeHtml(k.env)}</code>, keys are never stored here</span>`
        : "No API key needed.";
    $("#llm-url-row").style.display = s.url_editable ? "" : "none";
    if (!s.url_editable) $("#llm-url").value = "";
    $("#llm-url").placeholder = s.default_base_url || "https://host/v1";
    renderBadge();
}

function renderChips() {
    const box = $("#llm-chips"), m = st.models;
    const chips = (m?.models || []).map((x) =>
        `<button class="chip" data-model="${escapeHtml(x.name)}" style="${NOWRAP};cursor:pointer;max-width:100%;overflow:hidden;text-overflow:ellipsis" title="${escapeHtml(x.name)}">${escapeHtml(x.name)} · ${escapeHtml(x.fits)}</button>`).join("");
    box.innerHTML = chips
        + `<button class="btn small" id="llm-refresh" style="${NOWRAP}">[ REFRESH ]</button>`
        + (m ? `<span class="muted small">${m.models.length} shown · ${m.hidden} hidden (weak or no tool support)</span>` : "");
    const pull = $("#llm-pull"), rec = m?.recommendation;
    pull.innerHTML = rec && !rec.installed
        ? `Recommended: <b>${escapeHtml(rec.model)}</b> — ${escapeHtml(rec.reason)}.${rec.pull_command ? ` Run <code>${escapeHtml(rec.pull_command)}</code>` : ""}`
        : rec ? `Recommended: <b>${escapeHtml(rec.model)}</b> (installed)` : "";
    if (m?.error) say(`model list: ${m.error}`, true);
}

async function refreshModels() {
    $("#llm-chips").innerHTML = `<span class="muted small">asking the provider…</span>`;
    const r = await api("GET", `/v1/llm/models?provider=${encodeURIComponent(selected())}`);
    st.models = r.ok ? r.data : { models: [], hidden: 0, error: r.status === 409 ? "provider not confirmed yet" : `HTTP ${r.status}` };
    renderChips();
}

function fillForm() {
    const c = st.view.config;
    const sel = $("#llm-provider");
    const groups = { local: "Runs on your machine", third_party: "Sends the text to a third party" };
    sel.innerHTML = Object.entries(groups).map(([g, label]) =>
        `<optgroup label="${escapeHtml(label)}">${st.view.providers.filter((p) => p.group === g)
            .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.label)}</option>`).join("")}</optgroup>`).join("");
    sel.value = c.provider;
    $("#llm-model").value = c.model || "";
    $("#llm-url").value = c.base_url || "";
    $("#llm-agent").checked = c.agent_enabled;
    $("#llm-steps").value = c.max_steps;
    $("#llm-minutes").value = c.max_minutes;
    $("#llm-tokens").value = c.max_tokens;
    st.tested = c.tested;
    renderProvider();
}

function payload(extra = {}) {
    const s = spec(selected()), url = $("#llm-url").value.trim();
    return {
        provider: selected(), model: $("#llm-model").value.trim(),
        base_url: s.url_editable && url ? url : null,
        agent_enabled: $("#llm-agent").checked && stampOk(),
        max_steps: +$("#llm-steps").value, max_minutes: +$("#llm-minutes").value, max_tokens: +$("#llm-tokens").value,
        ...extra,
    };
}

async function save(extra = {}) {
    const r = await api("PUT", "/v1/llm/config", payload(extra));
    if (r.status === 409 && r.data?.privacy) {
        const label = spec(selected()).label;
        $("#llm-confirm").innerHTML = `<div class="panel" style="border-color:var(--sev-crit)"><div class="panel-body col" style="gap:8px">
            <b>${escapeHtml(label)} is a third party.</b><span>${escapeHtml(r.data.privacy)}</span>
            <button class="btn small" id="llm-confirm-yes" style="${NOWRAP};max-width:100%;overflow:hidden;text-overflow:ellipsis">[ CONFIRM · SEND TEXT TO ${escapeHtml(label.toUpperCase())} ]</button></div></div>`;
        return;
    }
    $("#llm-confirm").innerHTML = "";
    if (!r.ok) { say(typeof r.data?.detail === "string" ? r.data.detail : `save failed (HTTP ${r.status})`, true); return; }
    st.view = { ...st.view, ...r.data };
    st.tested = r.data.config.tested;
    renderBadge();
    say("saved");
}

async function runTest() {
    say("calling the model with a tool…");
    const body = { provider: selected(), model: $("#llm-model").value.trim() };
    const url = $("#llm-url").value.trim();
    if (spec(selected()).url_editable && url) body.base_url = url;   // test the endpoint you typed, not the saved one
    const r = await api("POST", "/v1/llm/test", body);
    if (!r.ok) { say(typeof r.data?.detail === "string" ? r.data.detail : `test failed (HTTP ${r.status})`, true); return; }
    st.tested = { provider: r.data.provider, model: r.data.model, ok: r.data.ok };
    renderBadge();
    say(`${r.data.ok ? "pass" : "fail"} · ${r.data.latency_ms} ms · ${r.data.detail}`, !r.data.ok);
}

async function mount_llm() {
    const r = await api("GET", "/v1/llm/config");
    if (!r.ok) { $("#llm-msg").innerHTML = `<div class="chip high">LLM manager unreachable</div>`; return; }
    st.view = r.data;
    fillForm();
    refreshModels();
    $("#llm-provider").addEventListener("change", () => { st.models = null; $("#llm-confirm").innerHTML = ""; renderProvider(); refreshModels(); });
    $("#llm-model").addEventListener("input", renderBadge);
    $("#llm-url").addEventListener("input", renderProvider);
    $("#llm-test").addEventListener("click", runTest);
    $("#llm-save").addEventListener("click", () => save());
    $("#llm-chips").addEventListener("click", (e) => {
        const chip = e.target.closest("[data-model]");
        if (chip) { $("#llm-model").value = chip.dataset.model; renderBadge(); }
        if (e.target.closest("#llm-refresh")) refreshModels();
    });
    $("#llm-confirm").addEventListener("click", (e) => { if (e.target.closest("#llm-confirm-yes")) save({ confirm_third_party: true }); });
}

export { mount_llm, view_llm };
