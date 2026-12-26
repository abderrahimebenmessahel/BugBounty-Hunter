/**
 * views/campaign-studio.js — the campaign studio: one operator workflow,
 * from a program to an approved operation.
 *
 * WHAT THIS SCREEN IS, HONESTLY:
 *
 *   **DEFAULT — the one-start workflow:** select a program, choose a
 *   campaign mode, click Start.  The platform enumerates the eligible
 *   assets from the program's current published scope, selects and ranks
 *   the registered capabilities itself, derives the policy-derived request
 *   budgets, runs the adaptive research loop, preserves evidence, builds
 *   campaign-wide candidate chains, and asks only when an input is
 *   genuinely missing.  The manual studio below is the expert view: it is
 *   optional and nothing in the default workflow needs it.
 *
 *   Step 1  Browse the persisted programs and pick one.
 *   Step 2  Read its CURRENT published scope through the program authority
 *           (HackerOne's public scope API — never a bug-bounty target) and
 *           see every stored asset evaluated against it.
 *   Step 3  Choose a registered capability whose contract fits, supply the
 *           exact inputs its contract requires, and prepare: a fresh root,
 *           a campaign record, a dossier, scope evidence and stage record.
 *   Step 4  Review one consolidated operation proposal.
 *   Step 5  Supply the two references only the operator can record (the
 *           approval binding and a distinct authorization reference); the
 *           envelope is issued by the existing authority FROM them.
 *   Step 6  Give the final explicit approval, bound by fingerprint to the
 *           exact issued operation.
 *   Step 7  Execute — the only step that can issue a target request, and
 *           only because every gate above passed.
 *
 * WHAT IT NEVER DOES: it invents no reference, no approval and no
 * authorization; it widens nothing after preparation (a change means a new
 * preparation, in a new root); and a typed "approve" cannot manufacture a
 * missing authorization reference.
 *
 * UPDATE DISCIPLINE: every step re-reads durable state through the API. A
 * refresh, a reconnect or an application restart shows the same
 * preparation; nothing is kept only in the browser.
 */

import {get, post} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";
import {perform} from "./actions.js";

function restrictionBadge(value) {
  const tone = value === "UNRESTRICTED" ? "ok"
    : value === "PROHIBITED" ? "danger" : "warn";
  return c.badge(value || "—", tone, value === "PROHIBITED"
    ? "the program's current instruction prohibits testing this asset" : null);
}

function stageBadge(status) {
  const tone = status === "ok" ? "ok" : status === "warning" ? "warn" : "danger";
  return c.badge(status, tone);
}

function yn(value) {
  return value === true ? "yes" : value === false ? "no" : "—";
}

function ageText(seconds) {
  if (seconds === null || seconds === undefined) return "unknown";
  if (seconds < 90) return `${Math.round(seconds)}s ago`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min ago`;
  return `${Math.round(seconds / 3600)} h ago`;
}

/**
 * Navigate the studio: the same view, new params (a full re-read).
 *
 * The hash is set directly because the framework's hashchange listener then
 * renders through the router; href() would otherwise resolve this view to
 * its first (parameter-less) route and drop the selection.
 */
function go(ctx, programId, slug) {
  const enc = (value) => encodeURIComponent(String(value || ""));
  let hash = "#/studio";
  if (programId && slug) hash = `#/studio/${enc(programId)}/${enc(slug)}`;
  else if (programId) hash = `#/studio/${enc(programId)}`;
  if (window.location.hash === hash) {
    // An action that changed durable state without changing the location:
    // re-render from the durable stores, or the operator keeps looking at
    // the pre-action state (the defect that made Issue and Approve look
    // like they did nothing).
    rerender(ctx);
    return;
  }
  window.location.hash = hash;
}

/** Re-render the current view from durable state, in place. */
function rerender(ctx) {
  const container = document.getElementById("view");
  if (ctx && ctx.router && container) {
    ctx.router.render(container, ctx);
  }
}

export default {
  title: "Campaign Studio",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Campaign Studio",
      "One workflow, from a persisted program to an approved operation: read the program's current published scope, let the system validate a candidate, prepare a fresh campaign, review one proposal, and stop at the explicit live-execution approval. No step here invents an authorization.",
      [c.button("Refresh", {icon: "replay", small: true,
        onClick: () => go(ctx, params.programId, params.slug)})]));

    const state = {
      programId: params.programId || null,
      campaignId: params.campaignId || null,
      slug: params.slug || null,
      capabilities: [],
      scope: null,
      scopeError: null,
      preparing: false,
    };

    const host = document.createElement("div");
    container.append(host);
    host.append(c.skeleton(4));

    let modes = {modes: [], default_mode: "coverage", error: null};
    try {
      modes = await get("/api/launch/modes");
    } catch (err) {
      // A recoverable read failure is not a view crash: the panel says so
      // and keeps the operator's selection, and retrying the route is safe.
      modes = {modes: [], default_mode: "coverage", error: err};
    }
    try {
      const [programs, capabilities, preparations] = await Promise.all([
        get("/api/studio/programs"),
        get("/api/studio/capabilities"),
        get("/api/studio/preparations"),
      ]);
      state.programs = rows(programs, "programs");
      state.capabilities = rows(capabilities, "capabilities");
      state.preparations = rows(preparations, "preparations");
      if (state.campaignId) {
        // Console/deep-link into the SAME durable launch controller.  This is
        // not a second campaign view: renderLaunch owns every subsequent
        // action and refresh through the normal scheduler/supervisor path.
        const launched = await get(
          `/api/launch/${encodeURIComponent(state.campaignId)}`);
        const live = launched.campaign || launched;
        state.campaign = {
          campaign_id: live.campaign_id, mode: live.mode,
          status: live.status, plan_summary: live.plan_summary,
          campaign: live,
        };
        state.programId = live.program_id;
      }
      // The cached current-scope evidence is read with the page, so a
      // selection, a refresh and a restart all show the same facts and no
      // state is lost to a re-render.  A failed read stays visible as a
      // failure; nothing is guessed from the local snapshot.
      if (state.programId) {
        const scope = await get(
          `/api/studio/programs/${encodeURIComponent(state.programId)}/scope`);
        state.scope = scope;
        state.scopeError = scope.ok ? null : scope.error;
      }
    } catch (err) {
      host.innerHTML = "";
      host.append(c.errorPanel(err));
      return;
    }
    host.innerHTML = "";

    // The default workflow: one program, one mode, one start.  The
    // platform plans and schedules the campaign itself.
    renderLaunch(host, state, ctx, modes);

    // The expert view: the manual studio, optional by design.
    const advanced = document.createElement("div");
    advanced.append(c.el("div", {class: "bbh-small bbh-muted",
      style: "margin-bottom:12px",
      text: "Everything below is optional. The default workflow above plans and schedules the campaign automatically; these steps exist for an expert operator who wants to prepare and approve one exact operation by hand."}));
    const advancedHost = document.createElement("div");
    advanced.append(advancedHost);
    host.append(c.section("Advanced (expert): the manual studio", advanced));
    renderPrograms(advancedHost, state, ctx);
    renderScope(advancedHost, state, ctx);
    renderCompose(advancedHost, state, ctx);
    renderPreparations(advancedHost, state, ctx);
    renderResearch(advancedHost, state, ctx);
    renderFlow(advancedHost, state, ctx);
  },
};

// ---------------------------------------------------------------------------
// Step 4 — the bounded offline research run (Class 1 only)
// ---------------------------------------------------------------------------

function renderResearch(host, state, ctx) {
  const panel = document.createElement("div");
  host.append(c.section("4 · Offline research (Class 1)", panel));
  if (!state.slug) {
    panel.append(c.card("No preparation selected", [
      c.empty("Prepare a campaign first",
        "The research run needs a prepared campaign: it reads its dossier, its scope evidence and its capability contract, and produces hypotheses and candidate chains entirely offline.")]));
    return;
  }
  panel.append(c.card("Bounded offline research", [
    c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:10px",
      text: "Runs the research roles over this campaign's durable state: hypotheses derived from the capability contract, candidate chains with every transition's precondition and evidence, an explainable ranking, and a validation plan that marks the one step which would need the existing authorization. It reaches no target and cannot promote any work into execution."}),
    c.el("div", {style: "display:flex;gap:8px;margin-top:10px"},
      c.button(state.running ? "Running…" : "Run bounded research", {
        variant: "primary", disabled: state.running,
        onClick: async () => {
          state.running = true;
          try {
            const payload = await post("/api/actions", {
              action: "research_run", slug: state.slug});
            state.research = payload.result || payload;
          } catch (err) {
            state.research = {status: "error",
                              note: err.message || String(err)};
          }
          state.running = false;
          renderResearchInto(panel, state, ctx);
        }})),
    c.el("div", {style: "margin-top:12px", id: "research-outcome"}),
  ]));
  renderResearchInto(panel, state, ctx);
}

function renderResearchInto(panel, state, ctx) {
  const host = panel.querySelector("#research-outcome");
  if (!host) return;
  host.innerHTML = "";
  const outcome = state.research;
  if (!outcome) {
    host.append(c.empty("No research run yet",
      "Start one; the result persists and survives a restart."));
    return;
  }
  if (outcome.status !== "completed") {
    host.append(c.el("div", {class: "bbh-notice bbh-warn",
      text: `Research ${outcome.status || "unavailable"}: ${outcome.note || (outcome.blockers || []).join("; ") || ""}`}));
    return;
  }
  host.append(c.keyValue([
    ["status", outcome.status],
    ["tasks completed", (outcome.tasks_completed || []).join(", ")],
    ["hypotheses", String((outcome.hypotheses || []).length)],
    ["candidate chains", String((outcome.chains || []).length)],
    ["model mode", outcome.no_model_mode ? "no-model (deterministic)"
                                        : outcome.model_provider],
    ["budget spent", JSON.stringify(outcome.budget_spent || {})],
    ["note", outcome.note, {break: true}],
  ]));
  if ((outcome.hypotheses || []).length) {
    host.append(c.el("div", {style: "margin-top:10px"}, c.table([
      {key: "statement", label: "Hypothesis",
       render: (row) => c.truncate(row.statement, 80)},
      {key: "status", label: "Status",
       render: (row) => c.badge(row.status || "hypothesis", "neutral")},
      {key: "mechanism", label: "Mechanism",
       render: (row) => c.truncate(row.mechanism, 50)},
      {key: "rejects_if", label: "Rejected if",
       render: (row) => c.truncate((row.rejects_if || []).join("; "), 50)},
    ], outcome.hypotheses)));
  }
  if ((outcome.chains || []).length) {
    host.append(c.el("div", {style: "margin-top:10px"},
      c.card("Candidate chains (hypotheses, not findings)", c.table([
        {key: "chain_id", label: "Chain", mono: true,
         render: (row) => c.truncate(row.chain_id, 30)},
        {key: "title", label: "Title"},
        {key: "conditions", label: "Conditions",
         render: (row) => c.truncate((row.conditions || []).join("; "), 50)},
        {key: "missing_links", label: "Missing links",
         render: (row) => c.truncate((row.missing_links || []).join("; ")
                                     || "none", 50)},
        {key: "contradictions", label: "Contradictions",
         render: (row) => c.truncate((row.contradictions || []).join("; ")
                                     || "none", 50)},
        {key: "approval_required", label: "Approval",
         render: (row) => c.badge(row.approval_required ? "required" : "no",
                                  "warn")},
      ], outcome.chains))));
  }
  if ((outcome.chain_scores || []).length) {
    host.append(c.el("div", {style: "margin-top:10px"},
      c.card("Explainable ranking", c.table([
        {key: "chain_id", label: "Chain", mono: true,
         render: (row) => c.truncate(row.chain_id, 30)},
        {key: "total", label: "Score"},
        {key: "explanation", label: "Why",
         render: (row) => c.truncate(row.explanation, 90)},
      ], outcome.chain_scores))));
  }
  if ((outcome.validation_plan || []).length) {
    host.append(c.el("div", {style: "margin-top:10px"},
      c.card("Validation plan", c.table([
        {key: "step", label: "Step",
         render: (row) => c.truncate(row.step, 70)},
        {key: "offline", label: "Offline",
         render: (row) => c.badge(row.offline ? "yes" : "no",
                                  row.offline ? "ok" : "danger")},
        {key: "requires_authorization", label: "Needs authorization",
         render: (row) => c.badge(row.requires_authorization ? "yes" : "no",
                                  row.requires_authorization ? "warn"
                                                             : "neutral")},
      ], outcome.validation_plan))));
  }
  if ((outcome.advisories || []).length) {
    host.append(c.el("div", {style: "margin-top:10px"},
      c.card("Advisory model readings (NON-AUTHORITATIVE)", c.table([
        {key: "role", label: "Role"},
        {key: "provider", label: "Provider"},
        {key: "schema_valid", label: "Schema valid",
         render: (row) => c.badge(String(row.schema_valid),
                                  row.schema_valid ? "ok" : "danger")},
        {key: "fact_support", label: "Fact support"},
        {key: "note", label: "Note",
         render: (row) => c.truncate(row.note, 60)},
      ], outcome.advisories))));
  }
}

// ---------------------------------------------------------------------------
// DEFAULT — launch a campaign: one program, one mode, one start
// ---------------------------------------------------------------------------

/**
 * A labelled control: the accessible pattern this file already uses
 * everywhere (a caption above an aria-labelled input).
 */
function labelFor(label, control) {
  return c.el("div", {style: "margin-bottom:10px"}, [
    c.el("label", {class: "bbh-tiny bbh-muted", text: label}),
    control,
  ]);
}

/**
 * The launch panel: the normal operator workflow.
 *
 * The operator selects a persisted program and a campaign mode and clicks
 * Start.  Everything else -- eligible-asset enumeration, capability
 * selection and ranking, policy-derived budgets, the adaptive loop, the
 * evidence, the chains, the final report -- is the platform's work.  The
 * panel then shows the campaign's live durable state: coverage per asset,
 * hypotheses, candidate chains, the exact operations awaiting approval and
 * the genuinely missing inputs, with pause/resume/stop controls.
 *
 * UPDATE DISCIPLINE: every read comes from the durable API; a refresh or a
 * restart shows the same campaign, and the panel re-renders after every
 * action (the same-hash re-render that keeps Issue and Approve honest).
 */
function renderLaunch(host, state, ctx, modes) {
  const panel = document.createElement("div");
  host.append(c.section("Launch a campaign — the default workflow", panel));
  panel.append(c.card("Select a program, choose a mode, start", [
    c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:10px",
      text: "The platform does the research planning: it reads the program's current published scope, enumerates only the assets that scope authorizes, selects and ranks the registered capabilities for each asset, derives the effective request budgets, and runs the adaptive loop offline — asking you only for a genuinely missing input or the approval of an exact operation."}),
    labelFor("Program", c.select(
      (state.programs || []).map((p) => ({value: p.program_id,
        label: `${p.name} (${p.status || "unknown"})`})),
      state.programId, {label: "Program", onChange: (value) => {
        state.programId = value;
        loadLaunchReadiness(panel, state, ctx, modes);
      }})),
    labelFor("Campaign mode", c.select((modes.modes || []).map((m) => ({
      value: m.mode, label: `${m.mode} — ${m.description}`})),
      modes.default_mode || "coverage", {label: "Campaign mode",
        onChange: () => loadLaunchReadiness(panel, state, ctx, modes)})),
    c.el("div", {style: "display:flex;gap:8px;margin-top:10px"},
      c.button("Check readiness", {small: true, icon: "check",
        onClick: () => loadLaunchReadiness(panel, state, ctx, modes)}),
      c.button("Start the campaign", {
        variant: "primary", icon: "play",
        disabled: !!state.launching,
        onClick: async () => {
          const programId =
            panel.querySelector('select[aria-label="Program"]').value;
          const mode =
            panel.querySelector('select[aria-label="Campaign mode"]').value;
          if (!programId) return;
          state.launching = true;
          try {
            const ready = await loadLaunchReadiness(
              panel, state, ctx, modes, programId, mode);
            if (ready && ready.launch_ready === false) {
              state.campaign = null;
              renderLaunchInto(panel, state, ctx, modes);
              return;
            }
            const payload = await post("/api/actions", {
              action: "launch_campaign", program_id: programId, mode});
            state.campaign = payload.result || payload;
            state.launchError = null;
          } catch (err) {
            // The structured error travels with its reason code: a policy
            // blocker, a refused launch and a transport failure each keep
            // their own identity instead of collapsing into one sentence.
            state.campaign = state.campaign || null;
            state.launchError = err;
          } finally {
            state.launching = false;
          }
          renderLaunchInto(panel, state, ctx, modes);
        }})),
  ]));
  // The durable campaign list, always visible: a campaign outlives the
  // request that started it, so after a refresh, a restart, or a launch
  // from another surface (the CLI, another tab) the operator can find and
  // follow it here without knowing its id in advance.
  const listHost = document.createElement("div");
  listHost.id = "campaign-list";
  panel.append(listHost);
  const outcome = document.createElement("div");
  panel.append(outcome);
  panel._outcome = outcome;
  renderLaunchInto(panel, state, ctx, modes);
  renderCampaignList(panel, state, ctx, modes);
  if (state.programId) {
    loadLaunchReadiness(panel, state, ctx, modes);
  }
}

/** Read-only preflight through the same planner, with cached scope only. */
async function loadLaunchReadiness(panel, state, ctx, modes,
                                   programId = null, mode = null) {
  const program = programId ||
    panel.querySelector('select[aria-label="Program"]').value;
  const selectedMode = mode ||
    panel.querySelector('select[aria-label="Campaign mode"]').value;
  if (!program) return null;
  try {
    const ready = await get(
      `/api/launch/${encodeURIComponent(program)}/readiness?mode=` +
      encodeURIComponent(selectedMode));
    state.readiness = ready;
    state.launchError = null;
    renderLaunchInto(panel, state, ctx, modes);
    return ready;
  } catch (err) {
    state.readiness = {launch_ready: false, verification_ready: false,
      blockers: [err.short || err.message]};
    renderLaunchInto(panel, state, ctx, modes);
    return state.readiness;
  }
}

//: The ONE value a campaign-level question names: the credential reference
//: and the budget authorization each ask for a single value, a fetch question
//: names three.  The API accepts whichever key the value arrives under.
function answerFieldFor(kind) {
  if (kind === "budget_authorization") {
    return "authorized_requests";
  }
  if (kind === "policy_research_handle") {
    return "hackerone_research_handle";
  }
  return kind || "answer";
}

//: A label that says WHAT to type: the question text says "a secret
//: reference", and the operator needs to know it is the opaque NAME, not the
//: credential itself -- the campaign refuses a secret here, by design.
function fieldLabel(kind, name) {
  if (kind === "credential_reference") {
    return "credential reference name (e.g. credential-ref-my-program)";
  }
  if (kind === "budget_authorization") {
    return "total requests to authorize";
  }
  if (kind === "policy_research_handle") {
    return "your HackerOne research username";
  }
  return `the ${name}`;
}

const TERMINAL_CAMPAIGN_STATES = new Set([
  "completed", "blocked", "budget_exhausted", "stopped", "failed"]);

function renderLaunchInto(panel, state, ctx, modes) {
  const host = panel._outcome;
  if (!host) return;
  host.innerHTML = "";
  if (state.launchError) {
    // A recoverable failure never clears the panel above it: the program
    // and mode selections stay exactly as the operator left them, and the
    // failure is rendered in the outcome area with its structured reason.
    const failure = state.launchError instanceof Error
      ? state.launchError
      : {message: String(state.launchError)};
    host.append(c.errorPanel(failure));
    return;
  }
  const readiness = state.readiness;
  if (readiness && !state.campaign) {
    const summary = readiness.plan_summary || {};
    const scope = readiness.scope_evidence || {};
    const limits = summary.effective_limits || {};
    host.append(c.card("Readiness before launch", [
      c.el("div", {style: "display:flex;gap:8px;align-items:center"},
        c.badge(readiness.launch_ready ? "ready to launch" : "not ready",
                readiness.launch_ready ? "ok" : "warn"),
        c.el("span", {class: "bbh-small bbh-muted",
          text: `Supervisor: ${readiness.supervisor_status || "unknown"}`})),
      c.table([
        {key: "scope", label: "Scope source", render: () =>
          c.truncate(scope.source || "cached scope evidence", 70)},
        {key: "retrieved", label: "Retrieved", render: () =>
          scope.retrieved_utc || "unknown"},
        {key: "eligible", label: "Eligible assets", render: () =>
          String(summary.eligible_asset_count || 0)},
        {key: "excluded", label: "Excluded assets", render: () =>
          String(summary.excluded_asset_count || 0)},
        {key: "capabilities", label: "Planned capabilities", render: () =>
          c.truncate((summary.planned_capability_coverage || []).join(", "),
                     70)},
        {key: "budget", label: "Campaign budget", render: () =>
          String(limits.campaign_total_requests || 0)},
        {key: "rate", label: "Rate window", render: () =>
          `${limits.requests_per_window || 0} per ${limits.window_seconds || 0}s`},
      ], [{}]),
      (readiness.blockers || []).length
        ? c.el("div", {class: "bbh-small", style: "color:#b3261e",
          text: `Blockers: ${readiness.blockers.join("; ")}`})
        : null,
      c.el("div", {class: "bbh-small bbh-muted",
        text: readiness.verification_requirement ||
          "Independent reproduction additionally requires a real candidate and a distinct operator-approved second authorization context."}),
    ]));
  }
  const campaign = state.campaign;
  if (!campaign) return;
  const summary = campaign.plan_summary || {};
  if (campaign.blocked) {
    host.append(c.card("The launch was blocked", [
      c.badge("blocked", "danger"),
      c.el("div", {class: "bbh-small", style: "margin-top:8px",
        text: campaign.error || "the campaign could not start"})]));
    return;
  }
  const mode = campaign.mode || "coverage";
  host.append(c.card("Campaign plan", [
    c.table([
      {key: "mode", label: "Mode", render: () => c.badge(mode, "neutral")},
      {key: "eligible", label: "Eligible assets",
        render: () => String(summary.eligible_asset_count || 0)},
      {key: "excluded", label: "Excluded (with reasons)",
        render: () => String(summary.excluded_asset_count || 0)},
      {key: "coverage", label: "Planned capabilities",
        render: () => c.truncate((summary.planned_capability_coverage ||
          []).join(", "), 70)},
      {key: "families", label: "Vulnerability families",
        render: () => c.truncate((summary.planned_family_coverage || [])
          .join(", "), 70)},
      {key: "actions", label: "Planned actions",
        render: () => String(summary.planned_action_count || 0)},
      {key: "requests", label: "Campaign request budget",
        render: () => String((summary.effective_limits || {})
          .campaign_total_requests || 0)},
      {key: "rate", label: "Effective rate", render: () => {
        const limits = summary.effective_limits || {};
        return `${limits.requests_per_window} per ${limits.window_seconds}s`;
      }},
      {key: "model", label: "Model assist", render: () =>
        c.badge(summary.model_assist ? "advisory only" : "off", "neutral")},
    ], [{}]),
    (summary.blockers || []).length
      ? c.el("div", {class: "bbh-small",
        style: "margin-top:8px;color:#b3261e",
        text: `Blockers: ${summary.blockers.join("; ")}`})
      : null,
  ]));

  // The live durable campaign: its status, coverage, evidence and chains.
  // A queued launch has no state yet: the panel polls the durable state
  // route (the supervisor drives the campaign), exactly as the console
  // view polls, and the timer stops when the operator navigates away.
  let live = campaign.campaign || null;
  if (!live && campaign.status === "queued" && campaign.campaign_id) {
    host.append(c.el("div", {class: "bbh-small bbh-muted",
      id: "campaign-queued",
      text: "The launch is queued as a durable supervisor task; the run "
            + "supervisor claims it on its next pass and drives the "
            + "campaign in bounded ticks. This panel follows it."}));
    startQueuedPoll(panel, state, ctx, modes, campaign.campaign_id);
  }
  if (live) {
    const status = live.status || "unknown";
    if (!TERMINAL_CAMPAIGN_STATES.has(status) && !panel._queuedTimer &&
        !panel._pollStarting) {
      startQueuedPoll(panel, state, ctx, modes, live.campaign_id);
    }
    if (TERMINAL_CAMPAIGN_STATES.has(status) && panel._queuedTimer) {
      clearInterval(panel._queuedTimer);
      panel._queuedTimer = null;
    }
    host.append(c.card("Live campaign", [
      c.el("div", {style: "display:flex;gap:8px;align-items:center"},
        c.badge(status, status === "completed" ? "ok"
          : String(status).startsWith("awaiting") ? "warn" : "neutral",
          status === "stopped" ? "the operator stopped the campaign" : null),
        c.el("span", {class: "bbh-small bbh-muted",
          text: live.terminal_reason || ""})),
      c.el("div", {style: "display:flex;gap:8px;margin-top:8px"},
        c.button("Pause", {small: true, icon: "pause",
          disabled: TERMINAL_CAMPAIGN_STATES.has(status) ||
            live.paused_by === "operator",
          onClick: () => launchControl(state, ctx, "launch_pause", panel,
            modes)}),
        c.button("Resume", {small: true, icon: "replay",
          disabled: TERMINAL_CAMPAIGN_STATES.has(status) ||
            live.paused_by !== "operator",
          onClick: () => launchControl(state, ctx, "launch_resume", panel,
            modes)}),
        c.button("Stop", {small: true, icon: "stop",
          disabled: TERMINAL_CAMPAIGN_STATES.has(status),
          onClick: () => launchControl(state, ctx, "launch_stop", panel,
            modes)})),
      c.table([
        {key: "asset", label: "Asset"},
        {key: "state", label: "Coverage", render: (r) => c.badge(r.state,
          r.state === "confirmed_finding" ? "ok"
            : String(r.state).startsWith("waiting") ? "warn"
            : String(r.state).startsWith("blocked") ? "danger"
            : "neutral")},
        {key: "assessed", label: "Capabilities assessed",
          render: (r) => c.truncate((r.assessed || []).join(", "), 50)},
        {key: "note", label: "What was established",
          render: (r) => c.truncate(r.note || "—", 70)},
      ], (live.coverage || []).map((row) => ({
        asset: row.asset, state: row.state,
        assessed: row.capabilities_assessed, note: row.note}))),
    ]));

    if (live.research_protocol) {
      const research = live.research_state || {};
      const stageA = research.stage_a || {};
      const stageB = research.stage_b || {};
      const blockers = research.capability_blockers || [];
      host.append(c.card("Unified multi-class research", [
        c.table([
          {key: "stage", label: "Research stage"},
          {key: "status", label: "Status", render: (r) =>
            c.badge(r.status || "pending", r.status === "complete" ||
              r.status === "quiescent" ? "ok" : "warn")},
          {key: "detail", label: "Durable progress"},
        ], [
          {stage: "Stage A — per-asset family research",
            status: stageA.status,
            detail: `${stageA.completed_families || 0} completed / ${stageA.family_count || 0} families; ${stageA.pending_families || 0} pending; ${stageA.blocked_families || 0} waiting on operator`},
          {stage: "Stage B — global evidence correlation",
            status: stageB.status,
            detail: `${stageB.final ? "final" : "incremental"}; ${stageB.correlation_runs || 0} correlation passes; ${stageB.observation_count || 0} observations; ${stageB.chain_count || 0} chains`},
        ]),
        (live.family_coverage || []).length ? c.el("h4",
          {text: "Vulnerability-family coverage"}) : null,
        (live.family_coverage || []).length ? c.table([
          {key: "asset", label: "Asset"},
          {key: "family", label: "Family"},
          {key: "status", label: "Test state", render: (r) =>
            c.badge(r.status, r.status === "completed" ? "ok" :
              r.status === "awaiting_operator" ? "warn" : "neutral")},
          {key: "evidence", label: "Evidence outcome", render: (r) =>
            c.badge(r.evidence_status || "not yet acquired",
              r.evidence_status === "indicator_observed" ? "warn" : "neutral")},
          {key: "cost", label: "Requests"},
          {key: "blocker", label: "Blocker / next action", render: (r) =>
            c.truncate([r.blocker, r.remediation].filter(Boolean).join(" — "), 60)},
        ], (live.family_coverage || []).map((row) => ({
          asset: row.asset, family: row.family, status: row.status,
          evidence_status: row.evidence_status,
          cost: row.request_cost || 0, blocker: row.blocker,
          remediation: row.remediation,
        }))) : null,
        blockers.length ? c.el("h4", {text: "Capability blockers"}) : null,
        blockers.length ? c.table([
          {key: "asset", label: "Asset"},
          {key: "capability_id", label: "Capability"},
          {key: "reason", label: "Precise blocker", render: (r) =>
            c.truncate(`${r.reason} ${r.remediation || ""}`, 75)},
        ], blockers) : null,
        c.el("div", {class: "bbh-small bbh-muted",
          text: "Family evidence is an observation, not a vulnerability verdict. Pending or unsupported work is never counted as completed coverage."}),
      ]));
    }

    if ((live.hypotheses || []).length) {
      host.append(c.card("Hypotheses (never findings until the evidence " +
        "says so)", [
        c.table([
          {key: "asset", label: "Asset"},
          {key: "statement", label: "Hypothesis",
            render: (r) => c.truncate(r.statement, 80)},
          {key: "provenance", label: "Provenance",
            render: (r) => c.truncate(r.provenance, 40)},
        ], live.hypotheses)]));
    }
    if ((live.chains || []).length) {
      host.append(c.card("Candidate chains (campaign-wide)", [
        c.table([
          {key: "title", label: "Chain",
            render: (r) => c.truncate(r.title, 60)},
          {key: "missing", label: "Missing links",
            render: (r) => c.truncate((r.missing_links || []).join("; "), 50)},
          {key: "approval", label: "Approval",
            render: (r) => c.badge(r.approval_required ? "required" : "no",
              r.approval_required ? "warn" : "neutral")},
          {key: "status", label: "Status",
            render: (r) => c.badge(r.status || "hypothesis", "neutral")},
        ], live.chains)]));
    }

    renderEvidenceAndFindings(host, state, ctx, panel, modes, live);

    // The operator boundary: pending inputs and pending approvals, each
    // approval bound to the exact operation fingerprint.
    const pendingRequests = (live.input_requests || [])
      .filter((r) => r.status === "pending");
    const pendingApprovals = (live.approvals || [])
      .filter((a) => a.status === "pending");
    if (pendingRequests.length || pendingApprovals.length) {
      const boundary = c.card("Waiting on you — only what is genuinely " +
        "necessary", [
        c.el("div", {class: "bbh-small bbh-muted",
          style: "margin-bottom:10px",
          text: "An input fills a research value the planner refused to invent; an approval authorizes one exact operation, bound by fingerprint. Neither widens scope, changes a budget or authorizes anything else."}),
      ]);
      host.append(boundary);
      for (const request of pendingRequests) {
        const box = c.el("div", {style: "margin-bottom:10px"});
        // The question text travels in the durable record: a campaign-level
        // question names no inputs, so without it the operator saw "Missing
        // research input for  ()" and nothing to type into.
        box.append(c.el("div", {class: "bbh-small bbh-strong",
          text: request.question || `Missing research input for ` +
                `${request.asset} ` +
                `(${(request.inputs_needed || []).join(", ")})`}));
        if (request.reason) {
          box.append(c.el("div", {class: "bbh-small bbh-muted",
            style: "margin-top:3px", text: request.reason}));
        }
        // A question that names no inputs is still a question: the campaign
        // asks for ONE value (the credential reference, the total request
        // budget, ...).  Rendering nothing left the Answer button posting an
        // empty object, which the API refuses -- the operator had no field.
        const named = (request.inputs_needed || []).length
          ? (request.inputs_needed || [])
          : [answerFieldFor(request.question_kind)];
        const fields = c.el("div",
          {style: "display:flex;gap:6px;margin-top:6px"});
        for (const name of named) {
          fields.append(c.input(
            fieldLabel(request.question_kind, name), "",
            {attrs: {name: `answer-${name}`}}));
        }
        fields.append(c.button("Answer",
          {small: true, variant: "primary",
            onClick: async () => {
              const answers = {};
              for (const name of named) {
                const input = fields.querySelector(
                  `input[name="answer-${name}"]`);
                answers[name] = input ? input.value : "";
              }
              try {
                await post("/api/actions", {
                  action: "launch_answer_input",
                  campaign_id: live.campaign_id,
                  request_id: request.request_id, answers});
                await refreshCampaign(state, ctx, panel, modes);
              } catch (err) {
                state.launchError = err;
                renderLaunchInto(panel, state, ctx, modes);
              }
            }}));
        box.append(fields);
        boundary.append(box);
      }
      for (const approval of pendingApprovals) {
        const box = c.el("div", {style: "margin-bottom:10px"});
        box.append(c.el("div", {class: "bbh-small",
          text: `Approve the exact operation on ${approval.asset} ` +
                `(${approval.capability_id}), fingerprint ` +
                `${approval.fingerprint}`}));
        const operation = approval.operation || {};
        box.append(c.table([
          {key: "method", label: "Method", render: () =>
            c.badge(operation.method || "GET", "neutral")},
          {key: "target", label: "Exact target", render: () =>
            c.truncate(operation.target_url || "—", 80)},
          {key: "inputs", label: "Resolved inputs", render: () =>
            c.truncate(JSON.stringify(operation.target_inputs || {}), 90)},
          {key: "cost", label: "Expected requests", render: () =>
            String(operation.expected_cost_requests || 1)},
          {key: "parents", label: "Evidence parents", render: () =>
            c.truncate((operation.evidence_dependencies || []).join(", ") || "—", 60)},
          {key: "principal", label: "Principal reference", render: () =>
            c.truncate(operation.credential_reference || "credential-free", 45)},
        ], [{}]));
        const fields = c.el("div",
          {style: "display:flex;gap:6px;margin-top:6px;flex-wrap:wrap"});
        const issuanceReference = c.input(
          "issuance approval reference", "",
          {attrs: {name: `issuance-${approval.fingerprint}`}});
        const authorizationReference = c.input(
          "authorization reference (distinct)", "",
          {attrs: {name: `authorization-${approval.fingerprint}`}});
        const reference = c.input("final approval reference", "",
          {attrs: {name: `approval-${approval.fingerprint}`}});
        fields.append(issuanceReference, authorizationReference, reference);
        fields.append(c.button("Approve this exact operation",
          {small: true, variant: "primary", icon: "check",
            onClick: async () => {
              try {
                await post("/api/actions", {
                  action: "launch_approve",
                  campaign_id: live.campaign_id,
                  fingerprint: approval.fingerprint,
                  issuance_approval_reference: issuanceReference.value,
                  authorization_reference: authorizationReference.value,
                  approval_reference: reference.value});
                await refreshCampaign(state, ctx, panel, modes);
              } catch (err) {
                state.launchError = err;
                renderLaunchInto(panel, state, ctx, modes);
              }
            }}));
        box.append(fields);
        boundary.append(box);
      }
    }

    host.append(c.el("div", {style: "margin-top:10px"},
      c.button("Open the campaign report", {small: true, icon: "file",
        onClick: async () => {
          try {
            const report = await get(
              `/api/launch/${encodeURIComponent(live.campaign_id)}/report`);
            state.report = report.report || report;
            renderLaunchReport(panel, state, ctx, modes);
          } catch (err) {
            state.launchError = err;
            renderLaunchInto(panel, state, ctx, modes);
          }
        }})));
  }
}

export function latestVerificationRequest(requests, findingId) {
  return (requests || [])
    .filter((item) => item.finding_id === findingId)
    .sort((a, b) => ((b.attempt || 1) - (a.attempt || 1)) ||
      String(b.verification_request_id)
        .localeCompare(String(a.verification_request_id)))[0] || null;
}

export function retryableVerificationOutcome(request, outcomes) {
  if (!request || request.status !== "finished") return false;
  const latest = (outcomes || []).find(
    (item) => item.outcome_id === request.latest_outcome_id);
  // SUPPORTED is terminal and not retryable.  Every other finished outcome
  // is explicitly retryable under a new, distinct approved context.
  return !latest || latest.status !== "SUPPORTED";
}

/** Evidence, candidates, real verification outcomes and safe export. */
function renderEvidenceAndFindings(host, state, ctx, panel, modes, live) {
  const spent = (live.budgets || {}).campaign_requests_spent || 0;
  const limits = (live.plan_summary || {}).effective_limits || {};
  host.append(c.card("Evidence and resource consumption", [
    c.table([
      {key: "spent", label: "Target requests spent", render: () =>
        `${spent} / ${limits.campaign_total_requests || "unknown"}`},
      {key: "verification", label: "Independent verification requests", render: () =>
        String((live.budgets || {}).verification_requests_spent || 0)},
      {key: "observations", label: "Observations", render: () =>
        String((live.totals || {}).observations || 0)},
      {key: "chains", label: "Chains", render: () =>
        String((live.totals || {}).chains || 0)},
      {key: "findings", label: "Candidate findings", render: () =>
        String((live.totals || {}).candidate_findings || 0)},
    ], [{}]),
    (live.observations || []).length ? c.table([
      {key: "asset", label: "Asset"},
      {key: "kind", label: "Kind", render: (r) => c.badge(r.kind,
        r.kind === "confirmed_finding" ? "ok" : "neutral")},
      {key: "statement", label: "Observation",
        render: (r) => c.truncate(r.statement, 80)},
      {key: "provenance", label: "Provenance",
        render: (r) => c.truncate(r.provenance, 45)},
    ], live.observations) : null,
  ]));

  if ((live.candidate_relationships || []).length) {
    host.append(c.card("Supported and rejected relationships", [
      c.table([
        {key: "relationship", label: "Relationship",
          render: (r) => c.truncate(`${r.edge.source_id} → ${r.edge.target_id} (${r.edge.relationship})`, 70)},
        {key: "status", label: "Validation", render: (r) =>
          c.badge(r.validation.status, r.validation.status === "supported" ? "ok"
            : r.validation.status === "rejected" ? "danger" : "warn")},
        {key: "reason", label: "Reason", render: (r) =>
          c.truncate((r.validation.reasons || []).join("; "), 70)},
      ], live.candidate_relationships),
    ]));
  }

  for (const [index, finding] of (live.candidate_findings || []).entries()) {
    const findingId = finding.finding_id;
    const request = latestVerificationRequest(
      live.verification_requests || [], findingId);
    const outcomes = (live.verification_outcomes || []).filter(
      (item) => item.finding_id === findingId);
    const retry = retryableVerificationOutcome(request, outcomes);
    const card = c.card(`Candidate finding — ${finding.status}`, [
      c.el("div", {style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap"},
        c.badge(finding.independently_validated ? "independently evaluated"
          : "not independently evaluated",
          finding.independently_validated ? "ok" : "warn"),
        finding.verification_review_required
          ? c.badge("operator review required", "danger") : null,
        finding.verification_eligibility
          ? c.badge(finding.verification_eligibility.eligible
            ? "second context required" : "verification blocked",
          finding.verification_eligibility.eligible ? "warn" : "neutral",
          finding.verification_eligibility.reason) : null),
      c.el("div", {class: "bbh-small", text: finding.claim || finding.title}),
      c.el("div", {class: "bbh-small bbh-muted",
        text: "A candidate is evidence and a reproduction recipe, not a vulnerability verdict."}),
      c.table([
        {key: "observation", label: "Observation", mono: true},
        {key: "authorization", label: "Authorization", mono: true},
        {key: "status", label: "HTTP"},
        {key: "digest", label: "Normalized body digest", mono: true,
          render: (r) => c.truncate(r.normalized_body_digest || r.body_digest, 24)},
      ], (finding.evidence || []).map((item) => ({
        observation: item.observation_id,
        authorization: item.authorization_id,
        status: item.response_status,
        normalized_body_digest: item.normalized_body_digest,
        body_digest: item.body_digest,
      }))),
      (finding.comparison || {}).type ? c.el("div", {class: "bbh-small",
        text: `Comparator: ${finding.comparison.type}; fields: ${(finding.comparison.fields || []).join(", ")}; normalization: ${finding.comparison.normalization}`})
        : c.el("div", {class: "bbh-small bbh-muted",
          text: `No deterministic comparator: ${(finding.comparison || {}).reason || "not available"}`}),
      finding.verification_eligibility
        ? c.el("div", {class: "bbh-small bbh-muted",
          text: finding.verification_eligibility.reason}) : null,
      c.el("h4", {class: "bbh-small", text: "Reproduction recipe"}),
      c.table([
        {key: "capability", label: "Capability"},
        {key: "target", label: "Exact target", render: (r) =>
          c.truncate(r.target_url, 65)},
        {key: "inputs", label: "Exact inputs", render: (r) =>
          c.truncate(JSON.stringify(r.target_inputs || {}), 55)},
        {key: "credential", label: "Opaque reference", render: (r) =>
          c.truncate(r.credential_reference || "—", 35)},
      ], (finding.reproduction?.steps || []).flatMap(
        (group) => group.requests || [])),
      c.button("Download reproduction bundle (JSON)", {small: true, icon: "file",
        onClick: () => downloadCandidateBundle(live.campaign_id, findingId)}),
    ]);

    if (request && (request.status === "pending_operator" || retry)) {
      const form = c.el("div", {style: "display:flex;gap:6px;flex-wrap:wrap;margin-top:8px"});
      const issuance = c.input("second-pass issuance approval", "",
        {attrs: {name: `verify-issuance-${index}`}});
      const authorization = c.input("second-pass authorization (distinct)", "",
        {attrs: {name: `verify-authorization-${index}`}});
      const final = c.input("second-pass final approval", "",
        {attrs: {name: `verify-final-${index}`}});
      form.append(issuance, authorization, final,
        c.button(request.status === "finished"
          ? "Retry independent reproduction"
          : "Start independent reproduction", {small: true,
          variant: "primary", icon: "play",
          onClick: async () => {
            try {
              await post("/api/actions", {
                action: "launch_start_verification",
                campaign_id: live.campaign_id, finding_id: findingId,
                issuance_approval_reference: issuance.value,
                authorization_reference: authorization.value,
                approval_reference: final.value});
              await refreshCampaign(state, ctx, panel, modes);
            } catch (err) {
              state.launchError = err;
              renderLaunchInto(panel, state, ctx, modes);
            }
          }}));
      card.append(c.el("div", {class: "bbh-small bbh-muted",
        text: "This second pass requires fresh, distinct operator-approved references. The supervisor executes it through the real driver; approval here does not mark the finding verified."}), form);
    } else if (request) {
      card.append(c.el("div", {class: "bbh-small bbh-muted",
        text: `Verification request: ${request.status}`}));
    }
    if (outcomes.length) {
      card.append(c.el("h4", {class: "bbh-small", text: "Independent verification outcomes"}),
        c.table([
          {key: "status", label: "Outcome", render: (r) => c.badge(r.status,
            r.status === "SUPPORTED" ? "ok"
              : r.status === "REFUTED" ? "danger" : "warn")},
          {key: "requests", label: "Real requests"},
          {key: "reason", label: "Reason", render: (r) =>
            c.truncate(r.reason || "—", 80)},
          {key: "created", label: "Recorded", render: (r) => r.created_utc},
        ], outcomes.map((item) => ({
          status: item.status, requests: item.requests_executed,
          reason: item.reason, created: item.created_utc}))));
    }
    host.append(card);
  }

  if ((live.recent_events || []).length) {
    host.append(c.card("Recent scheduler events", [
      c.table([
        {key: "event", label: "Event"},
        {key: "asset", label: "Asset"},
        {key: "detail", label: "Detail", render: (r) =>
          c.truncate(r.why || r.reason || r.status || r.note || "—", 65)},
      ], live.recent_events.slice(-20).reverse()),
    ]));
  }
}

/** Actual client-side JSON download of the allowlisted server bundle. */
async function downloadCandidateBundle(campaignId, findingId) {
  const bundle = await get(
    `/api/launch/${encodeURIComponent(campaignId)}/candidate?finding_id=` +
    encodeURIComponent(findingId));
  const blob = new Blob([JSON.stringify(bundle, null, 2)],
                        {type: "application/json"});
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${findingId}-reproduction.json`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** The durable campaign list, with a Follow control for each. */
async function renderCampaignList(panel, state, ctx, modes) {
  const host = panel.querySelector("#campaign-list");
  if (!host) return;
  if (!host) return;
  host.innerHTML = "";
  try {
    const payload = await get("/api/launch/campaigns");
    const campaigns = (payload.payload || payload).campaigns || [];
    if (!campaigns.length) {
      host.append(c.el("div", {class: "bbh-small bbh-muted",
        text: "No durable campaign exists in this tree yet."}));
      return;
    }
    const table = c.table([
      {key: "campaign", label: "Campaign",
        render: (r) => c.truncate(r.campaign_id, 44)},
      {key: "mode", label: "Mode", render: (r) => c.badge(r.mode, "neutral")},
      {key: "status", label: "Status", render: (r) => c.badge(r.status,
        r.status === "completed" ? "ok"
          : String(r.status).startsWith("awaiting") ? "warn"
          : r.status === "blocked" || r.status === "stopped" ? "danger"
          : "neutral")},
      {key: "iterations", label: "Iterations",
        render: (r) => String(r.iterations)},
      {key: "follow", label: "", render: (r) => c.button("Follow", {
        small: true, icon: "replay",
        onClick: async () => {
          try {
            // Adopt the durable campaign with its real plan summary: the
            // state route carries it, so the plan table shows the actual
            // eligible assets, budgets and rate -- never zeros.
            const payload = await get(
              `/api/launch/${encodeURIComponent(r.campaign_id)}`);
            const live = payload.campaign || payload;
            state.campaign = {
              campaign_id: r.campaign_id, mode: live.mode || r.mode,
              status: live.status || r.status,
              plan_summary: live.plan_summary || {},
              campaign: live,
            };
          } catch (err) {
            // A failed adopt is a structured failure, not a silent stub.
            state.campaign = {
              campaign_id: r.campaign_id, mode: r.mode, status: r.status,
              plan_summary: {}, campaign: null,
            };
            state.launchError = err;
          }
          state.launchError = state.launchError || null;
          renderLaunchInto(panel, state, ctx, modes);
          if (!state.launchError) {
            startQueuedPoll(panel, state, ctx, modes, r.campaign_id);
          }
        }})},
    ], campaigns);
    host.append(c.card("Durable campaigns in this tree", [table]));
  } catch {
    // A server that predates this route simply has no list to show: that
    // is not a failure of the launch workflow, so the panel stays quiet
    // rather than reporting an error the operator cannot act on.
  }
}

/** Poll a queued campaign's durable state until it has one. */
function startQueuedPoll(panel, state, ctx, modes, campaignId) {
  if (panel._pollStarting) return;
  panel._pollStarting = true;
  if (panel._queuedTimer) {
    clearInterval(panel._queuedTimer);
  }
  pollQueuedOnce(panel, state, ctx, modes, campaignId).then((again) => {
    panel._pollStarting = false;
    if (!again) {
      panel._queuedTimer = null;
      return;
    }
    panel._queuedTimer = setInterval(async () => {
      if (!document.body.contains(panel)) {
        clearInterval(panel._queuedTimer);
        panel._queuedTimer = null;
        return;
      }
      const more = await pollQueuedOnce(panel, state, ctx, modes,
        campaignId);
      if (!more) {
        clearInterval(panel._queuedTimer);
        panel._queuedTimer = null;
      }
    }, 2500);
  });
}

/** Keep an active operator control attached while a background poll lands.
 *
 * The poll must continue to adopt durable state, but replacing an input or
 * button under the operator clears unsent references and detaches the click
 * target.  Explicit action refreshes do not call this predicate: they render
 * immediately after the operation has completed.
 */
export function deferCampaignRenderForOperator(panel, doc = document) {
  const active = doc.activeElement;
  if (!active || !panel.contains(active)) return false;
  return new Set(["INPUT", "TEXTAREA", "SELECT", "BUTTON"]).has(
    active.tagName);
}

/** One poll: adopt the durable campaign when it exists. Returns whether to
 * keep polling. */
async function pollQueuedOnce(panel, state, ctx, modes, campaignId) {
  try {
    const payload = await get(
      `/api/launch/${encodeURIComponent(campaignId)}`);
    const live = payload.campaign || payload;
    if (!live || !live.campaign_id) {
      return true;
    }
    state.campaign = {
      ...state.campaign,
      campaign: live,
      status: live.status,
      plan_summary: state.campaign.plan_summary,
      mode: live.mode,
    };
    state.launchError = null;
    if (!deferCampaignRenderForOperator(panel)) {
      renderLaunchInto(panel, state, ctx, modes);
    }
    // Keep following running, waiting, parked and approval-gated work.  Only
    // a truthful terminal state stops the timer.  A deferred presentation
    // refresh never defers the durable-state update above.
    return !TERMINAL_CAMPAIGN_STATES.has(live.status);
  } catch {
    // A failed poll keeps the queued notice and tries again: the last
    // truthful render is never cleared by a transport failure.
    return true;
  }
}

/** Re-read the durable campaign and re-render the launch panel. */
async function refreshCampaign(state, ctx, panel, modes) {
  const live = state.campaign && state.campaign.campaign;
  if (!live) return;
  try {
    const payload = await get(
      `/api/launch/${encodeURIComponent(live.campaign_id)}`);
    state.campaign = {
      ...state.campaign,
      campaign: payload.campaign || payload,
      status: (payload.campaign || payload).status,
      plan_summary: state.campaign.plan_summary,
    };
    state.launchError = null;
  } catch (err) {
    state.launchError = err;
  }
  renderLaunchInto(panel, state, ctx, modes);
}

/** One control action (pause/resume/stop), then a re-render. */
async function launchControl(state, ctx, action, panel, modes) {
  const live = state.campaign && state.campaign.campaign;
  if (!live) return;
  try {
    const payload = await post("/api/actions",
      {action, campaign_id: live.campaign_id});
    const result = payload.result || payload;
    state.campaign = {
      ...state.campaign,
      campaign: result.campaign || state.campaign.campaign,
      status: result.status || state.campaign.status,
    };
    state.launchError = null;
  } catch (err) {
    state.launchError = err;
  }
  renderLaunchInto(panel, state, ctx, modes);
}

/** The reproducible final report, with each part in its own honest class. */
function renderLaunchReport(panel, state, ctx, modes) {
  const host = panel._outcome;
  if (!host) return;
  const report = state.report;
  if (!report) {
    renderLaunchInto(panel, state, ctx, modes);
    return;
  }
  host.innerHTML = "";
  host.append(c.card("Final report", [
    c.button("Back to the campaign", {small: true,
      onClick: () => renderLaunchInto(panel, state, ctx, modes)}),
    c.table([
      {key: "campaign", label: "Campaign",
        render: () => c.truncate(report.campaign_id, 40)},
      {key: "mode", label: "Mode",
        render: () => c.badge(report.mode, "neutral")},
      {key: "status", label: "Status", render: () => c.badge(report.status,
        report.status === "completed" ? "ok" : "warn")},
      {key: "reason", label: "Terminal reason",
        render: () => c.truncate(report.terminal_reason || "—", 80)},
    ], [{}]),
    c.el("h4", {class: "bbh-small", style: "margin-top:12px",
      text: "Demonstrated (executed and retained)"}),
    c.table([
      {key: "asset", label: "Asset"},
      {key: "kind", label: "Kind", render: (r) => c.badge(r.kind,
        r.kind === "confirmed_finding" ? "ok" : "neutral")},
      {key: "statement", label: "What was observed",
        render: (r) => c.truncate(r.statement, 80)},
    ], report.demonstrated || []),
    c.el("h4", {class: "bbh-small", style: "margin-top:12px",
      text: "Candidate findings (never upgraded without real reproduction)"}),
    c.table([
      {key: "finding_id", label: "Finding", mono: true},
      {key: "status", label: "Status", render: (r) => c.badge(r.status,
        r.status === "confirmed" ? "ok"
          : r.status === "refuted" ? "danger" : "warn")},
      {key: "independent", label: "Independently evaluated",
        render: (r) => c.badge(r.independently_validated ? "yes" : "no",
          r.independently_validated ? "ok" : "warn")},
      {key: "claim", label: "Observation",
        render: (r) => c.truncate(r.claim, 80)},
    ], report.candidate_findings || []),
    c.el("h4", {class: "bbh-small", style: "margin-top:12px",
      text: "Independent verification outcomes"}),
    c.table([
      {key: "finding_id", label: "Finding", mono: true},
      {key: "status", label: "Outcome", render: (r) => c.badge(r.status,
        r.status === "SUPPORTED" ? "ok"
          : r.status === "REFUTED" ? "danger" : "warn")},
      {key: "requests_executed", label: "Real requests"},
      {key: "reason", label: "Reason", render: (r) =>
        c.truncate(r.reason || "—", 70)},
    ], report.verification_outcomes || []),
    c.el("h4", {class: "bbh-small", style: "margin-top:12px",
      text: "Hypotheses (not findings)"}),
    c.table([
      {key: "asset", label: "Asset"},
      {key: "statement", label: "Hypothesis",
        render: (r) => c.truncate(r.statement, 80)},
    ], report.hypotheses || []),
    c.el("h4", {class: "bbh-small", style: "margin-top:12px",
      text: "Negative results (evidence of what was attempted)"}),
    c.table([
      {key: "asset", label: "Asset"},
      {key: "kind", label: "Kind"},
      {key: "statement", label: "Recorded",
        render: (r) => c.truncate(r.statement, 80)},
    ], report.negative_results || []),
    c.el("h4", {class: "bbh-small", style: "margin-top:12px",
      text: "What remains unknown"}),
    c.table([
      {key: "asset", label: "Asset"},
      {key: "assessed", label: "Assessed capabilities",
        render: (r) => c.truncate((r.assessed_capabilities || []).join(", "),
          50)},
      {key: "statement", label: "Statement",
        render: (r) => c.truncate(r.statement, 80)},
    ], report.what_remains_unknown || []),
  ]));
}

// ---------------------------------------------------------------------------
// Step 1 — the program browser
// ---------------------------------------------------------------------------

function renderPrograms(host, state, ctx) {
  const programs = state.programs || [];
  const pickHost = document.createElement("div");
  const card = c.card("1 · Pick a program", [
    c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:10px",
      text: "Every persisted program record. The stored snapshot is a local copy: its currency is established in step 2, which reads the program's current published scope."}),
    c.el("input", {class: "bbh-input", placeholder: "Search programs by name or id…",
      "aria-label": "Search programs", style: "width:100%;margin-bottom:10px"}),
    pickHost,
  ]);
  const search = card.querySelector("input");

  function paint(filter = "") {
    pickHost.innerHTML = "";
    const needle = filter.trim().toLowerCase();
    const shown = programs.filter((row) => !needle
      || row.name.toLowerCase().includes(needle)
      || String(row.program_id).includes(needle));
    if (!shown.length) {
      pickHost.append(c.empty("No program matches",
        "No persisted program record matches this search."));
      return;
    }
    pickHost.append(c.table([
      {key: "name", label: "Program"},
      {key: "program_id", label: "ID", mono: true},
      {key: "status", label: "Status", render: (row) => c.badge(row.status, "neutral")},
      {key: "bounty", label: "Stored bounty", render: (row) => c.badge(
        row.stored_has_bounty ? "has_bounty" : "not marked",
        row.stored_has_bounty ? "ok" : "neutral")},
      {key: "scope", label: "Stored scope", render: (row) =>
        `${row.url_asset_count} URL assets / ${row.wildcard_url_assets} wildcard`},
      {key: "freshness", label: "Stored freshness", render: (row) =>
        row.last_reviewed ? c.relativeTime(row.last_reviewed) : "never reviewed"},
      {key: "pick", label: "", render: (row) => c.button(
        state.programId === String(row.program_id) ? "Selected" : "Select",
        {small: true,
         variant: state.programId === String(row.program_id) ? "primary" : "default",
         onClick: () => go(ctx, String(row.program_id), null)})},
    ], shown.map((row) => ({...row, pick: ""}))));
  }
  search.addEventListener("input", () => paint(search.value));
  paint();
  host.append(c.section("Programs", card));
}

// ---------------------------------------------------------------------------
// Step 2 — the current published scope
// ---------------------------------------------------------------------------

function renderScope(host, state, ctx) {
  if (!state.programId) {
    host.append(c.section("2 · Current published scope", c.card(
      "No program selected",
      [c.empty("Pick a program above",
        "The scope view reads the current published scope of the program you select.")])));
    return;
  }
  const scopePanel = document.createElement("div");
  const body = [
    c.el("div", {class: "bbh-grid", "data-cols": "2", style: "margin-bottom:10px"},
      c.metric("Program", state.programId),
      c.metric("Current scope", state.scope
        ? (state.scope.ok ? "read" : "unavailable") : "not read yet")),
  ];
  if (state.scopeError) {
    body.push(c.el("div", {class: "bbh-notice bbh-danger", style: "margin:8px 0",
      text: `The program's current published scope could not be read: ${state.scopeError}. Preparation is blocked rather than guessed from the local copy.`}));
  }
  body.push(scopePanel);
  body.push(c.el("div", {style: "display:flex;gap:8px;margin-top:10px"},
    c.button("Read current published scope", {variant: "primary", small: true,
      onClick: async () => {
        try {
          state.scope = await get(
            `/api/studio/programs/${encodeURIComponent(state.programId)}/scope?refresh=1`);
          state.scopeError = state.scope.ok ? null : state.scope.error;
        } catch (err) {
          state.scope = null;
          state.scopeError = err.message || String(err);
        }
        renderScopeInto(scopePanel, state, ctx);
      }}),
    c.button("Re-check cached evidence", {small: true,
      onClick: async () => {
        state.scope = await get(
          `/api/studio/programs/${encodeURIComponent(state.programId)}/scope`);
        state.scopeError = state.scope.ok ? null : state.scope.error;
        renderScopeInto(scopePanel, state, ctx);
      }})));

  host.append(c.section("Scope", c.card(
    "2 · Current published scope (program authority)", body)));
  renderScopeInto(scopePanel, state, ctx);
}

/** Paint (or re-paint) the scope facts and candidate table in one place. */
function renderScopeInto(scopePanel, state, ctx) {
  scopePanel.innerHTML = "";
  const s = state.scope;
  if (!s) return;
  const facts = document.createElement("div");
  if (!s.ok) {
    facts.append(c.el("div", {class: "bbh-notice bbh-danger",
      text: s.error || "the current published scope could not be read"}));
    scopePanel.append(facts);
    return;
  }
  facts.append(c.keyValue([
    ["source", s.source, {break: true}],
    ["retrieved", s.retrieved_utc
      ? `${c.maybeDate(s.retrieved_utc)} (${ageText(s.age_seconds)})` : "—"],
    ["program offers bounties (current)", yn(s.offers_bounties)],
    ["stored snapshot last reviewed", s.stored_last_reviewed
      ? c.maybeDate(s.stored_last_reviewed) : "never"],
    ["selectable candidates", String(s.selectable_count)],
  ]));
  const table = c.table([
    {key: "asset", label: "Asset", mono: true},
    {key: "in_current", label: "Current scope",
      render: (row) => c.badge(yn(row.in_current), row.in_current ? "ok" : "danger")},
    {key: "eligible", label: "Bounty eligible", render: (row) => c.badge(
      yn(row.eligible_for_bounty), row.eligible_for_bounty ? "ok" : "neutral")},
    {key: "restriction", label: "Restriction",
      render: (row) => restrictionBadge(row.restriction)},
    {key: "reason", label: "Why", render: (row) => c.truncate(row.reason, 90)},
    {key: "pick", label: "", render: (row) => c.button(
      row.selectable ? "Use this asset" : "Not selectable",
      {small: true, disabled: !row.selectable, onClick: () => {
        // Fill the compose form directly: the selection must never
        // re-render the page and lose what the operator already typed.
        const input = document.querySelector(
          'input[aria-label="hostname"]');
        if (input) input.value = row.asset;
      }})},
  ], s.candidates.map((row) => ({...row, pick: ""})));
  facts.append(c.el("div", {style: "margin-top:10px"}, table));
  if (!s.selectable_count) {
    facts.append(c.el("div", {class: "bbh-notice bbh-warn", style: "margin-top:10px",
      text: "No asset in this program's current published scope is selectable by this workflow. Pick another program, or propose the capability through the campaign engine directly."}));
  }
  scopePanel.append(facts);
}

// ---------------------------------------------------------------------------
// Step 3 — compose and prepare
// ---------------------------------------------------------------------------

function renderCompose(host, state, ctx) {
  if (!state.programId) return;
  const offerable = state.capabilities.filter((cap) => cap.offerable);
  if (!offerable.length) {
    host.append(c.section("Prepare", c.card("3 · Compose the operation",
      [c.empty("No offerable capability",
        "No registered capability fits a read-only, credential-free public observation.")])));
    return;
  }
  const capability = offerable[0];

  const body = [
    c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:10px",
      text: capability.purpose}),
    c.keyValue([
      ["methods", capability.methods.join(", ")],
      ["request budget (capability maximum)", String(capability.max_requests)],
      ["credential policy", capability.credential_policy],
      ["redirect policy", capability.redirect_policy],
      ["why this capability fits", capability.reason, {break: true}],
    ]),
  ];
  body.push(c.el("label", {class: "bbh-tiny bbh-muted",
    style: "display:block;margin-top:10px",
    text: "The asset hostname this operation targets — an exact in-scope URL asset from the table above. Use this asset fills it; the service re-validates it against the stored snapshot and the current published scope."}));
  body.push(c.el("input", {class: "bbh-input", style: "width:100%",
    "aria-label": "hostname", placeholder: "apps.nextcloud.com",
    value: (state.inputs || {}).hostname ?? ""}));
  for (const [name, prompt, placeholder] of capability.input_prompts) {
    body.push(c.el("label", {class: "bbh-tiny bbh-muted",
      style: "display:block;margin-top:10px", text: prompt}));
    body.push(c.el("input", {class: "bbh-input", style: "width:100%",
      "aria-label": name, placeholder: placeholder || "",
      value: (state.inputs || {})[name] ?? ""}));
  }
  const stageHost = document.createElement("div");
  body.push(stageHost);
  if (state.preparation) {
    stageHost.append(renderPreparationResult(state.preparation));
  }

  const card = c.card("3 · Compose and prepare", [
    ...body,
    c.el("div", {style: "display:flex;gap:8px;margin-top:12px"},
      c.button(state.preparing ? "Preparing…" : "Prepare campaign",
        {variant: "primary", disabled: state.preparing,
         onClick: async () => {
           const values = {action: "prepare_campaign",
                           program_id: state.programId,
                           capability_id: capability.capability_id,
                           hostname: (state.inputs || {}).hostname || ""};
           card.querySelectorAll("input[aria-label]").forEach((input) => {
             values[input.getAttribute("aria-label")] = input.value.trim();
           });
           state.preparing = true;
           try {
             const payload = await post("/api/actions", values);
             state.preparation = payload.result || payload;
             const slug = state.preparation && state.preparation.slug;
             if (slug) go(ctx, state.programId, slug);
           } catch (err) {
             state.preparation = {blocked: true,
               error: err.message || String(err), stages: []};
           }
           state.preparing = false;
           if (!(state.preparation && state.preparation.slug)) {
             go(ctx, state.programId, null);
           }
         }})),
  ]);
  host.append(c.section("Prepare", card));
}

function renderPreparationResult(prepared) {
  if (prepared.blocked) {
    return c.el("div", {class: "bbh-notice bbh-danger", style: "margin-top:12px"},
      c.el("strong", {text: "Preparation blocked. "}),
      c.el("span", {text: prepared.error || "A required precondition is missing."}));
  }
  const dossier = prepared.dossier || {};
  const target = dossier.target || {};
  const budget = dossier.budget || {};
  const cap = dossier.capability || {};
  return c.el("div", {style: "margin-top:12px"},
    c.card("Prepared operation", [
      c.keyValue([
        ["campaign id", prepared.campaign_id, {mono: true, break: true}],
        ["fresh root slug", prepared.slug, {mono: true, break: true}],
        ["exact target", target.url || prepared.target_url, {mono: true, break: true}],
        ["capability", cap.capability_id, {mono: true}],
        ["method", (cap.methods || []).join(", ")],
        ["budget", `${budget.max_total_requests} total / ${budget.per_operation_max_requests} per operation`],
        ["credential policy", cap.credential_policy],
        ["redirect policy", cap.redirect_policy],
        ["expiry rule", dossier.expiry],
        ["scope evidence", dossier.scope_evidence
          ? `${dossier.scope_evidence.source}, retrieved ${dossier.scope_evidence.retrieved_utc}` : "—", {break: true}],
        ["authorization state", prepared.authorization_state, {break: true}],
      ]),
      c.el("div", {style: "margin-top:10px"}, c.table([
        {key: "status", label: "Stage", render: (row) => stageBadge(row.status)},
        {key: "name", label: "Name", mono: true},
        {key: "reason", label: "Recorded fact"},
      ], prepared.stages || [])),
      c.el("div", {class: "bbh-small bbh-muted", style: "margin-top:8px",
        text: "A change to the program, target, capability or budget means a NEW preparation in a NEW root: nothing prepared here is edited afterwards."}),
    ]));
}

// ---------------------------------------------------------------------------
// The prepared campaigns
// ---------------------------------------------------------------------------

function renderPreparations(host, state, ctx) {
  const list = state.preparations || [];
  const slugOf = (row) => String(row.fresh_root || "").split(/[\\/]/).pop();
  host.append(c.section("Prepared campaigns", c.card(
    list.length ? "Every prepared campaign in this data tree" : "No prepared campaign yet",
    list.length ? c.table([
      {key: "program_id", label: "Program"},
      {key: "campaign_id", label: "Campaign", mono: true},
      {key: "target_url", label: "Target", mono: true,
        render: (row) => c.truncate(row.target_url, 60)},
      {key: "issued_state", label: "Issued", render: (row) => c.badge(
        row.issued ? "operation issued" : "not issued", row.issued ? "ok" : "neutral")},
      {key: "approved_state", label: "Final approval", render: (row) => c.badge(
        row.approved ? "recorded" : "none", row.approved ? "ok" : "warn")},
      {key: "open", label: "", render: (row) => c.button("Open", {small: true,
        onClick: () => go(ctx, String(row.program_id), slugOf(row))})},
    ], list.map((row) => ({...row, issued_state: "", approved_state: "", open: ""})))
    : c.empty("Nothing prepared",
      "Prepare a campaign above; it will appear here and can be reopened after a restart."))));
}

// ---------------------------------------------------------------------------
// Steps 4-7 — review, authorize, approve, execute
// ---------------------------------------------------------------------------

function renderFlow(host, state, ctx) {
  const panel = document.createElement("div");
  host.append(c.section("4-7 · Review, authorize, approve, execute", panel));
  const slug = state.slug;
  if (!slug) {
    panel.append(c.card("No preparation selected",
      [c.empty("Open a prepared campaign",
        "Choose one from the list above. The review, the two references, the final approval and execution all happen on the selected preparation.")]));
    return;
  }
  panel.append(c.skeleton(3));
  (async () => {
    let detail;
    try {
      detail = await get(`/api/studio/preparations/${encodeURIComponent(slug)}`);
    } catch (err) {
      panel.innerHTML = "";
      panel.append(c.errorPanel(err));
      return;
    }
    panel.innerHTML = "";
    const prepared = detail.prepared || {};
    const dossier = prepared.dossier || {};
    const operation = detail.operation;
    const approval = detail.approval;

    panel.append(c.card("The exact operation you are reviewing", c.keyValue([
      ["program", `${dossier.program?.name || prepared.program_id} (id ${prepared.program_id})`],
      ["target", prepared.target_url, {mono: true, break: true}],
      ["capability", prepared.capability_id, {mono: true, break: true}],
      ["budget", `${prepared.budget?.max_total_requests} total / ${prepared.budget?.per_operation_max_requests} per operation`],
      ["credential / redirect policy",
        `${dossier.capability?.credential_policy} / ${dossier.capability?.redirect_policy}`],
      ["scope evidence", dossier.scope_evidence
        ? `${dossier.scope_evidence.source}, retrieved ${dossier.scope_evidence.retrieved_utc}` : "—", {break: true}],
      ["prohibited actions",
        `${(dossier.prohibited || []).length} declared by the capability contract`],
      ["operation identity",
        operation?.operation_identity
          || "derived at issuance from your two references", {mono: true, break: true}],
      ["envelope", operation?.envelope_id || "not issued yet", {mono: true, break: true}],
      ["final approval", detail.approval_valid
        ? "recorded and bound to this operation"
        : (detail.approval_reason || "not recorded"), {break: true}],
    ])));

    // 5 — the operator's two references.
    if (!operation) {
      panel.append(c.card("5 · The two references only you can record",
        c.el("div", {},
          c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:8px",
            text: "The envelope is minted by the existing issuance authority FROM these two values. They are never invented here. The approval binding names the approval you recorded out of band; the authorization reference is the distinct authorization record for this exact operation. Both are yours: the engine cannot substitute them."}),
          ...labeledInput("Approval reference (an approval you recorded out of band)", "approval_reference"),
          ...labeledInput("Authorization reference (distinct from the approval binding)", "authorization_reference"),
          c.el("div", {style: "display:flex;gap:8px;margin-top:10px"},
            c.button("Issue the operation", {variant: "primary",
              onClick: async () => {
                const values = readInputs(panel, ["approval_reference", "authorization_reference"]);
                await perform("issue_operation", {slug}, {slug, ...values},
                  () => go(ctx, state.programId, slug));
              }})))));
    } else {
      panel.append(c.card("5 · Issued", c.keyValue([
        ["envelope id", operation.envelope_id, {mono: true, break: true}],
        ["envelope fingerprint", operation.envelope_fingerprint, {mono: true, break: true}],
        ["authorization reference", operation.authorization_reference_supplied || "—"],
        ["issued", operation.issued_epoch ? c.maybeDate(operation.issued_epoch * 1000) : "—"],
        ["expires", operation.expiration_epoch ? c.maybeDate(operation.expiration_epoch * 1000) : "—"],
        ["budget", `${operation.max_total_requests} total / ${operation.per_operation_max_requests} per operation`],
        ["safety policy", `${(operation.safety_policy || []).length} prohibitions`],
      ])));
    }

    // 6 — the final explicit approval.
    if (operation && !detail.approval_valid) {
      panel.append(c.card("6 · Final approval of this exact operation",
        c.el("div", {},
          c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:8px",
            text: "This approval is bound by a fingerprint over the program, target, capability, method, budget, policies, expiry and operation identity. Any change to any of them invalidates it. It records your decision; it grants nothing by itself, and a generic typed approve cannot stand in for it."}),
          ...labeledInput("Your approval reference for this final approval", "final_approval_reference"),
          c.el("div", {style: "display:flex;gap:8px;margin-top:10px"},
            c.button("Approve this exact operation", {variant: "primary",
              onClick: async () => {
                const values = readInputs(panel, ["final_approval_reference"]);
                await perform("approve_operation", {slug},
                  {slug, approval_reference: values.final_approval_reference},
                  () => go(ctx, state.programId, slug));
              }})))));
    } else if (operation && detail.approval_valid) {
      panel.append(c.card("6 · Approved", c.keyValue([
        ["bound to", approval?.binding_fingerprint, {mono: true}],
        ["approved operation", approval?.operation?.target_url, {mono: true, break: true}],
        ["approved", approval?.approved_epoch ? c.maybeDate(approval.approved_epoch * 1000) : "—"],
        ["note", approval?.note, {break: true}],
      ])));
    }

    // 7 — execution.
    if (operation && detail.approval_valid) {
      const outcomeHost = document.createElement("div");
      panel.append(c.card("7 · Execute — the only step that can issue a request",
        c.el("div", {},
          c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:8px",
            text: "All sixteen gates re-verify, the budget is debited before anything is issued, the frozen Phase 31 runner issues exactly one request to the exact target above, and the retained reference is recorded. This is the first live step of the campaign."}),
          c.el("div", {style: "display:flex;gap:8px"},
            c.button("Execute the authorized operation", {variant: "danger",
              onClick: async () => {
                await perform("execute", {slug}, {slug}, (payload) => {
                  // Show the outcome, then re-render from durable state so
                  // the budget, the journal and the readiness reflect what
                  // actually happened rather than what the operator hoped.
                  const result = (payload && payload.result) || payload || {};
                  outcomeHost.innerHTML = "";
                  outcomeHost.append(renderExecutionResult(result));
                  go(ctx, state.programId, slug);
                });
              }})),
          outcomeHost)));
    }

    // The durable journal and readiness.
    const journal = rows(detail, "journal");
    if (journal.length) {
      panel.append(c.el("div", {style: "margin-top:12px"}, c.card(
        "Campaign journal (durable)", c.table([
          {key: "kind", label: "Event", mono: true},
          {key: "recorded_epoch", label: "When",
            render: (row) => row.recorded_epoch ? c.maybeDate(row.recorded_epoch * 1000) : "—"},
          {key: "detail", label: "Detail",
            render: (row) => c.truncate(JSON.stringify(row.detail || {}), 110)},
        ], journal))));
    }
    const readiness = rows(detail.state || {}, "readiness");
    if (readiness.length) {
      panel.append(c.el("div", {style: "margin-top:12px"}, c.card(
        "Readiness (the engine's own checks)", c.table([
          {key: "result", label: "Result", render: (row) => c.badge(row.result,
            row.result === "PASS" ? "ok" : row.result === "FAIL" ? "warn" : "neutral")},
          {key: "reason", label: "Reason"},
        ], readiness))));
    }
  })();
}

function renderExecutionResult(result) {
  const outcome = (result && result.result) || result || {};
  const gates = outcome.gates || [];
  const failed = gates.filter((gate) => gate.result === "FAIL");
  return c.card("Execution outcome", [
    c.keyValue([
      ["executed", yn(outcome.executed)],
      ["requests made", String(outcome.requests_made ?? 0)],
      ["budget consumed", String(outcome.requests_consumed ?? 0)],
      ["runner status", outcome.runner_status || "—"],
      ["stop reason", outcome.stop_reason || "—"],
      ["refused", yn(outcome.refused)],
      ["reason", outcome.refusal_detail || outcome.detail || "—", {break: true}],
      ["retained evidence", outcome.recorded
        ? `${outcome.recorded.evidence_count} reference(s)` : "none retained"],
      ["gates passed", `${gates.length - failed.length} of ${gates.length}`],
    ]),
    failed.length ? c.el("div", {class: "bbh-notice bbh-warn", style: "margin-top:8px",
      text: `Stopped at gate ${failed[0].index} (${failed[0].name}): ${failed[0].reason}`}) : null,
  ]);
}

// ---------------------------------------------------------------------------

function labeledInput(text, name) {
  return [
    c.el("label", {class: "bbh-tiny bbh-muted",
      style: "display:block;margin-top:8px", text}),
    c.el("input", {class: "bbh-input", style: "width:100%",
      "aria-label": name, autocomplete: "off"}),
  ];
}

function readInputs(panel, names) {
  const values = {};
  for (const name of names) {
    const input = panel.querySelector(`input[aria-label="${name}"]`);
    values[name] = input ? input.value.trim() : "";
  }
  return values;
}
