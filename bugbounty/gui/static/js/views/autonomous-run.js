/**
 * views/autonomous-run.js — the one-click autonomous run dashboard.
 *
 * This is the operator's main screen for a run: one button starts it, and
 * this screen shows what the run is doing, in real time.
 *
 * WHAT THIS SCREEN IS, HONESTLY:
 *
 * * The button does NOT choose a program and does NOT run the orchestrator
 *   in the browser. It records a start request; the run supervisor — a
 *   separate process, spawned by `bbh gui` — selects the candidate from the
 *   stored program records and drives the same `Orchestrator.run_program`
 *   that `bbh campaign run` drives. One engine, one set of gates.
 * * Every field below is read back from the durable stores (the run record,
 *   the event journal, the operator-input store). A refresh, a reconnect or
 *   an application restart shows the same run; it never resets the bots and
 *   never invents a new one.
 * * The four bots are internal Python modules, not registered Hermes agents.
 *   Their states come from the orchestrator's journal, which the
 *   orchestrator wrote through the existing safety gates.
 * * "completed" on a bot card means that bot's stage finished. It does NOT
 *   mean a vulnerability was confirmed. Only the recorded terminal outcome
 *   says what the run actually established, and it is never derived from a
 *   bot having completed.
 * * This screen issues no target request and creates no authority.
 *
 * UPDATE DISCIPLINE: the poll updates values in place. It never rebuilds
 * the response form, so a typed answer survives a refresh.
 */

import {get, post} from "../api.js";
import * as c from "../components.js";

const POLL_MS = 2000;
const EVENT_LIMIT = 200;

const BOT_LABELS = {
  recon: "ReconBot",
  exploit: "ExploitBot",
  solver: "SolverBot",
  guardian: "Guardian",
};

const BOT_PURPOSE = {
  recon: "Authorized program & attack-surface research (offline, read-only)",
  exploit: "Controlled validation of eligible candidates",
  solver: "Evidence analysis, classification, blocker resolution",
  guardian: "Scope, authorization, budget and stop enforcement",
};

/** What each bot state means, so the operator is never guessing. */
const STATE_MEANING = {
  idle: "registered for this run; it has not begun",
  queued: "the run ended before this bot's stage was reached",
  running: "working on its stage now",
  waiting_for_approval: "paused for an approval decision",
  input_waiting: "paused at a checkpoint; it needs an answer from you",
  paused: "paused",
  blocked: "refused by a gate — a correct outcome, not a crash",
  completed: "its stage finished; this does NOT mean a finding was confirmed",
  failed: "it raised an error",
  cancelled: "the run was stopped before it finished",
};

function toneForState(state) {
  switch (state) {
    case "completed": return "ok";
    case "running": return "info";
    case "waiting_for_approval": return "warn";
    case "input_waiting": return "warn";
    case "blocked": return "bad";
    case "failed": return "bad";
    case "paused": return "warn";
    case "cancelled": return "muted";
    default: return "muted";
  }
}

function formatEpoch(value) {
  const n = Number(value);
  if (!n) return "—";
  return new Date(n * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z";
}

function elapsed(run) {
  if (!run) return "—";
  const start = Number(run.started_epoch || run.created_epoch || 0);
  const end = Number(run.finished_epoch || 0);
  if (!start) return "—";
  const seconds = Math.max(0, (end || Math.floor(Date.now() / 1000)) - start);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  return `${minutes}m ${seconds % 60}s`;
}

export const autonomousRun = {
  title: "Autonomous Run",

  async render(container, params, ctx) {
    const state = {
      run: null,
      bots: {},
      pending: null,
      events: [],
      candidates: null,
      busy: false,
      answerError: "",
      notice: "",
      lastRequestId: "",
    };

    const head = c.pageHead(
      "Autonomous Run",
      "One button starts a run. The supervisor selects the candidate from the stored program records and drives the same orchestrator the CLI drives.");

    const startButton = c.button("Start Autonomous Run",
                                 {id: "run-start", variant: "primary"});
    const refreshButton = c.button("Refresh", {id: "run-refresh"});

    const runCard = c.el("div", {});
    const selectionCard = c.el("div", {});
    const botsGrid = c.el("div", {class: "grid grid-4"});
    const inboxCard = c.el("div", {});
    const inputCard = c.el("div", {});
    const modelCard2 = c.el("div", {});
    const outcomeCard = c.el("div", {});
    const blockersCard = c.el("div", {});
    const streamCard = c.el("div", {});
    const modelCard = c.el("div", {});

    const layout = c.el("div", {class: "stack"},
      c.card("The run", runCard),
      c.card("Selected candidate", selectionCard),
      c.card("The four bots", botsGrid),
      c.card("Operator inbox", inboxCard),
      c.card("Answer the request", inputCard),
      c.card("Model providers", modelCard2),
      c.card("Outcome", outcomeCard),
      c.card("Blockers", blockersCard),
      c.card("Model assistance", modelCard),
      c.card("Event stream", streamCard));

    container.replaceChildren(head, c.el("div", {class: "stack"},
      c.toolbar(startButton, refreshButton), layout));

    // -- the start action ------------------------------------------------

    startButton.addEventListener("click", async () => {
      if (state.busy) return;
      state.busy = true;
      startButton.disabled = true;
      try {
        // One request id per click attempt. A double click therefore cannot
        // create two runs: the supervisor takes a request exactly once.
        const requestId = `start-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        state.lastRequestId = requestId;
        const result = await post("/api/run/start",
                                  {request_id: requestId, requested_by: "operator-dashboard"});
        if (result.requested === false) {
          // A refusing preflight writes no durable request. Never tell the
          // operator that a run was recorded; show why it was refused and
          // what would make the next start possible.
          const blockers = (result.preflight_blockers || [])
            .map((item) => item.summary || item.detail || item.code)
            .filter(Boolean);
          state.notice = "Start refused. No request was written." +
            (blockers.length ? " " + blockers.join(" ") : "");
          c.toast(state.notice, "bad");
        } else {
          state.notice = result.supervisor_online
            ? "Start request recorded. The supervisor is selecting a candidate."
            : "Start request recorded. The supervisor is not running at this " +
              "instant; the request is durable and the run starts as soon as " +
              "it is.";
          c.toast(state.notice, "info");
        }
        await load();
      } catch (err) {
        // A refused start (a run is already in flight) is a truthful
        // answer, not a failure of the button: the operator is told which
        // run is in flight and what to do.
        state.notice = err.short || err.message;
        c.toast(state.notice, err.reasonCode === "RUN_ALREADY_IN_FLIGHT"
                ? "warn" : "bad");
      } finally {
        state.busy = false;
        startButton.disabled = false;
      }
    });

    refreshButton.addEventListener("click", () => load());

    // -- painting --------------------------------------------------------

    function paintRun(view) {
      const run = view.run || null;
      state.run = run;
      const supervisor = view.supervisor || {};
      const runStatus = view.run_status || "idle";
      runCard.replaceChildren(c.el("div", {class: "stack"},
        c.badge(runStatus,
                runStatus === "blocked" ? "bad"
                : runStatus === "awaiting_input" ? "warn"
                : runStatus === "completed" ? "ok" : "info",
                "Run status"),
        c.keyValue([
          ["Run id", run ? run.run_id : "—"],
          ["Campaign", view.campaign_id || "—"],
          ["Stage", view.stage || "—"],
          ["Program", run ? `${run.program_name || "?"} (${run.program_id || "?"})` : "—"],
          ["Capability", run ? run.capability_id || "—" : "—"],
          ["Elapsed", elapsed(run)],
          ["Events recorded", String(view.event_count || 0)],
          ["Supervisor", supervisor.ui_status || "offline"],
          ["Network requests by this view",
           String(view.network_requests_made_by_this_view)],
          ["Authority created by this view",
           String(view.authority_created_by_this_view)],
        ]),
        state.notice
          ? c.el("p", {class: "muted"}, state.notice)
          : null));
    }

    function paintSelection(view) {
      const candidate = view.selected || (state.candidates
        ? state.candidates.selected : null);
      if (!candidate) {
        const report = state.candidates || {};
        selectionCard.replaceChildren(c.el("div", {class: "stack"},
          c.el("p", {class: "muted"},
            "No candidate has been selected yet."),
          report.no_eligible_candidate_reason
            ? c.el("p", {}, report.no_eligible_candidate_reason)
            : null,
          report.next_legitimate_step
            ? c.el("p", {}, report.next_legitimate_step)
            : null,
          (report.unreadable_records || []).length
            ? c.section("Stored records that could not be read",
                c.el("ul", {}, ...report.unreadable_records.map(
                  (r) => c.el("li", {}, `${r.record}: ${r.reason}`))))
            : null));
        return;
      }
      const criteria = candidate.criteria || [];
      const hard = criteria.filter((x) => x.hard);
      const soft = criteria.filter((x) => !x.hard);
      selectionCard.replaceChildren(c.el("div", {class: "stack"},
        c.keyValue([
          ["Program", `${candidate.name || "?"} (${candidate.program_id})`],
          ["Source", candidate.source || "programs_dir"],
          ["Platform", candidate.platform || "—"],
          ["Program status", candidate.status || "—"],
          ["Offers a bounty", candidate.has_bounty ? "yes" : "no"],
          ["In-scope assets", String(candidate.in_scope_asset_count || 0)],
          ["Concrete targets", String(candidate.concrete_asset_count || 0)],
          ["Wildcard assets", String(candidate.wildcard_asset_count || 0)],
          ["Out-of-scope assets", String(candidate.out_of_scope_asset_count || 0)],
          ["Score", String(candidate.score || 0)],
          // Scope and authorization are separate facts, and the score says
          // nothing about either being sufficient to test.
          ["Scope", candidate.scope_state || "unknown"],
          ["Authorization", candidate.authorization_state
            || "not_evaluated_by_selection"],
          ["Ready for live execution", candidate.live_execution_ready
            ? "yes" : "no"],
        ]),
        candidate.live_execution_blocker
          ? c.el("p", {}, candidate.live_execution_blocker)
          : null,
        candidate.next_legitimate_step
          ? c.el("p", {class: "muted"}, candidate.next_legitimate_step)
          : null,
        c.section("Why this program was chosen",
          c.el("div", {class: "stack"},
            ...soft.map((x) => c.keyValue([[x.name,
              `${x.satisfied ? "yes" : "no"} — ${x.detail}`]])),
            c.el("p", {class: "muted"},
              `Eligibility: ${hard.every((x) => x.satisfied)
                ? "every hard criterion is satisfied."
                : "NOT eligible."}`))),
        candidate.demoted
          ? c.el("p", {}, "Demoted: " + (candidate.demotion_reason || ""))
          : null,
        candidate.target_preview && candidate.target_preview.length
          ? c.section("Discovered in-scope targets",
              c.el("ul", {}, ...candidate.target_preview.map(
                (t) => c.el("li", {}, c.el("code", {}, t)))))
          : null,
        (candidate.missing_prerequisites || []).length
          ? c.section("Missing prerequisites",
              c.el("ul", {}, ...candidate.missing_prerequisites.map(
                (m) => c.el("li", {}, m))))
          : null));
    }

    function paintBots(bots) {
      state.bots = bots || {};
      botsGrid.replaceChildren(
        ...Object.keys(BOT_LABELS).map((bot) => {
          const entry = bots[bot] || {};
          const value = entry.state || "idle";
          // Whether the stage ran is a separate fact from the state the
          // bot ended in: "queued" means the run ended before this stage
          // was reached, which is not the same as a stage that completed.
          const invoked = entry.stage_invoked === true;
          return c.card(BOT_LABELS[bot], c.el("div", {class: "stack"},
            c.badge(value, toneForState(value), "Bot state"),
            c.el("p", {class: "muted"},
              STATE_MEANING[value] || "state not recorded"),
            c.keyValue([
              ["Stage invoked", invoked ? "yes" : "no"],
              ["Purpose", BOT_PURPOSE[bot]],
              ["Activity", entry.activity || "—"],
              ["Progress", (entry.progress === null || entry.progress === undefined)
                ? "not measurable" : String(entry.progress)],
              ["Last update", formatEpoch(entry.last_update_epoch)],
              ["Evidence refs", String((entry.evidence_refs || []).length)],
              ["Blocker", entry.blocker || "—"],
            ])));
        }));
    }

    function requestScope(request) {
      // The exact scope the request names, when the run's own metadata
      // carries one (the approval request names the proposed target).  A
      // request that names no target says so, rather than implying the run
      // may act anywhere.
      const meta = request.metadata || {};
      const target = meta.proposed_target || meta.target_url || "";
      return target
        ? `target ${target} (campaign ${request.campaign_id || "—"})`
        : `no target named; the campaign is ${request.campaign_id || "—"}`;
    }

    function requestAllowedTypes(request) {
      // What the request will accept: the input type is the action, and the
      // validation hint is the exact shape of an acceptable answer.
      const hint = request.validation && request.validation.hint
        ? request.validation.hint : "";
      return request.input_type + (hint ? ` — ${hint}` : "");
    }

    function requestExpiry(request) {
      if (!request.expires_epoch) return "no deadline recorded";
      return formatEpoch(request.expires_epoch) +
        (request.status === "pending" ? "" : " (this request is not pending)");
    }

    function paintInbox(requests) {
      const pending = requests.filter((r) => r.status === "pending");
      const answered = requests.filter((r) => r.status === "answered");
      const rows = pending.concat(answered).map((r) => ({
        request: r,
        waiting: r.status === "pending",
      }));
      if (!rows.length) {
        inboxCard.replaceChildren(c.el("p", {class: "muted"},
          "The inbox is empty. A run raises a request here when it needs " +
          "something only you can supply — an approval reference, a " +
          "clarification, or a configuration value."));
        return;
      }
      inboxCard.replaceChildren(c.el("div", {class: "stack"},
        c.el("p", {class: "muted"},
          `${pending.length} waiting, ${answered.length} answered. ` +
          "Answering a request supplies information. It authorises no " +
          "request: the authorization envelope is still required separately."),
        ...rows.map(({request, waiting}) => c.el("div", {class: "stack"},
          c.badge(waiting ? "waiting" : "answered", waiting ? "warn" : "ok",
                  "Request"),
          c.keyValue([
            ["Request", request.request_id],
            ["Run", request.run_id],
            ["Stage / task", `${request.stage} (${request.component})`],
            ["Question", request.question],
            ["Why it is required", request.reason || "—"],
            ["Exact scope", requestScope(request)],
            ["Allowed response", requestAllowedTypes(request)],
            ["Expires", requestExpiry(request)],
            ["Already answered", request.answered_epoch ? "yes" : "no"],
            ["Status", request.status],
          ])))));
    }

    function paintProviders(view) {
      const rows = (view.providers || []).map((p) => c.keyValue([
        ["Provider", p.provider],
        ["Model", p.model || "(not configured)"],
        ["Key configured", p.key_present ? "yes" : "no — " + (p.key_env || "unnamed")],
        ["Calls this data tree", String(p.calls || 0)],
        ["Failures", String(p.failures || 0)],
        ["Mean latency", p.calls ? (p.mean_latency_seconds + "s") : "—"],
        ["Tokens (prompt/completion)",
          `${p.prompt_tokens || 0} / ${p.completion_tokens || 0}`],
        ["Last failure class", p.last_failure_class || "none recorded"],
      ]));
      const disclosure = view.disclosure || {};
      const allowed = (disclosure.allowed || []).length
        ? disclosure.allowed.join(", ")
        : "nothing (the default: no identifiable context leaves this machine)";
      modelCard2.replaceChildren(c.el("div", {class: "stack"},
        rows.length ? c.el("div", {class: "stack"}, ...rows)
          : c.el("p", {class: "muted"}, "No provider is configured."),
        c.el("p", {class: "muted"},
          "Model output is advisory. It cannot select a target, widen a " +
          "scope, satisfy an approval, or admit evidence — the existing " +
          "gates decide every one of those. This view reads configuration " +
          "and the run's durable telemetry; it contacts no provider and " +
          "shows no key value."),
        c.el("p", {class: "muted"},
          "Permitted to leave this machine: " + allowed)));
    }

    function paintInput(view) {
      const request = view.pending_input || null;
      state.pending = request;
      if (!request) {
        // Clear the marker so a later request for the same stage rebuilds
        // the form instead of reusing a stale one.
        inputCard.dataset.requestId = "";
        inputCard.replaceChildren(c.el("p", {class: "muted"},
          "Nothing is waiting for you. A run raises a request here when it " +
          "needs something only you can supply."));
        return;
      }
      // The form is rebuilt only when the request itself changes, so a typed
      // answer is never destroyed by the poll.
      if (inputCard.dataset.requestId === request.request_id) {
        return;
      }
      inputCard.dataset.requestId = request.request_id;
      const field = c.input(request.validation && request.validation.hint
                            ? request.validation.hint
                            : "Your answer", "", {type: "text"});
      const submit = c.button("Submit answer", {id: "run-answer"});
      const error = c.el("p", {class: "bbh-error"}, state.answerError || "");
      submit.addEventListener("click", async () => {
        submit.disabled = true;
        state.answerError = "";
        try {
          await post("/api/run/input", {
            request_id: request.request_id,
            run_id: request.run_id,
            value: field.value,
          });
          state.answerError = "";
          inputCard.dataset.requestId = "";
          c.toast("Answer recorded. The run resumes from its checkpoint.", "ok");
          await load();
        } catch (err) {
          state.answerError = err.message;
          error.textContent = err.message;
        } finally {
          submit.disabled = false;
        }
      });
      inputCard.replaceChildren(c.el("div", {class: "stack"},
        c.badge(request.input_type, "warn", "Requested input"),
        c.el("h3", {}, request.question),
        c.el("p", {class: "muted"}, request.reason),
        c.keyValue([
          ["Request id", request.request_id],
          ["Run id", request.run_id],
          ["Component", request.component],
          ["Stage / task", request.stage],
          ["Exact scope", requestScope(request)],
          ["Allowed response", requestAllowedTypes(request)],
          ["Expires", requestExpiry(request)],
          ["Already answered", request.answered_epoch ? "yes" : "no"],
          ["Sensitivity", request.sensitivity],
          ["Required", request.required ? "yes" : "no"],
          ["Status", request.status],
        ]),
        field,
        error,
        c.toolbar(submit),
        c.el("p", {class: "muted"},
          "Recording an answer supplies information only. It authorises no " +
          "request: the authorization envelope is still required separately.")));
    }

    function paintOutcome(view) {
      const run = view.run || null;
      const outcome = view.terminal_outcome || (run && run.terminal_outcome) || "";
      const runStatus = view.run_status || "";
      outcomeCard.replaceChildren(c.el("div", {class: "stack"},
        c.badge(outcome || (runStatus || "in progress"),
                outcome ? (outcome === "blocked" ? "bad" : "ok")
                        : (runStatus === "awaiting_input" ? "warn" : "info"),
                "Recorded terminal outcome"),
        c.keyValue([
          ["Outcome", outcome || "not yet terminal"],
          ["Reason", (run && run.terminal_reason) || "—"],
          ["Blocker", (run && run.blocker) || "—"],
          ["Requests consumed", String((run && run.requests_consumed) || 0)],
          ["Gates passed", String((run && run.gates_passed) || 0)],
          ["Gates failed", String((run && run.gates_failed) || 0)],
        ]),
        c.el("p", {class: "muted"},
          "The outcome is derived from the recorded execution and the " +
          "admissible evidence — never from a bot having completed.")));
    }

    function paintBlockers(view) {
      const list = view.blockers || [];
      blockersCard.replaceChildren(list.length
        ? c.el("div", {class: "stack"},
            ...list.map((b) => c.el("div", {class: "stack"},
              c.badge(b.bot, "bad", "Bot"),
              c.el("code", {}, b.blocker || ""),
              c.el("span", {class: "muted"}, formatEpoch(b.timestamp_epoch)))))
        : c.el("p", {class: "muted"}, "No blockers recorded."));
    }

    function paintModel(status) {
      const daemon = status.daemon || {};
      const defaults = status.console_defaults || {};
      const online = status.ui_status && status.ui_status !== "offline";
      const providerError = daemon.error || "";
      modelCard.replaceChildren(c.el("div", {class: "stack"},
        c.keyValue([
          ["Used by this run", "no — the orchestration, the gates and the " +
           "outcome are deterministic"],
          ["Hermes console", online ? status.ui_status : "offline"],
          ["Configured provider", defaults.provider || "(not configured)"],
          ["Configured model", defaults.model || "(not configured)"],
          ["Reasoning", defaults.reasoning || "(not configured)"],
          ["Provider error", providerError || "none reported"],
        ]),
        online
          ? c.el("p", {class: "muted"},
              "The model session is available for operator interaction on the " +
              "Hermes Console screen. It is not part of this run's " +
              "decision path, and it cannot widen a scope, an approval, an " +
              "authorization or an evidence-admission gate.")
          : c.el("p", {class: "muted"},
              "The model provider is not reachable from this GUI. Nothing in " +
              "this run depends on it: the run continues, and no " +
              "model-assisted analysis is reported as successful.")));
    }

    async function load() {
      try {
        const view = await get("/api/run/current");
        paintRun(view);
        paintBots(view.bots || {});
        // The inbox lists every request this data tree holds, so a question
        // left waiting by an earlier run is visible too -- an operator should
        // never have to know which run raised a request to find it.
        try {
          const inbox = await get("/api/run/inputs");
          paintInbox(inbox.requests || []);
        } catch (err) {
          inboxCard.replaceChildren(c.el("p", {class: "muted"},
            "The operator inbox is unavailable: " + err.message));
        }
        try {
          paintProviders(await get("/api/model/status"));
        } catch (err) {
          modelCard2.replaceChildren(c.el("p", {class: "muted"},
            "The model-provider view is unavailable: " + err.message));
        }
        paintInput(view);
        paintOutcome(view);
        paintBlockers(view);

        // The selection preview is loaded once and then refreshed with the
        // run, so the rationale the operator reads is the one the run
        // actually recorded.
        if (!state.candidates) {
          state.candidates = await get("/api/run/candidates");
        } else {
          const fresh = await get("/api/run/candidates");
          if (fresh.selected) {
            state.candidates = fresh;
          }
        }
        const recorded = (view.run && view.run.selected_candidate) || null;
        paintSelection({selected: recorded || state.candidates.selected});

        if (view.campaign_id) {
          const eventsView = await get("/api/orchestration/events",
              {campaign_id: view.campaign_id, limit: String(EVENT_LIMIT)});
          state.events = eventsView.events || [];
          streamCard.replaceChildren(state.events.length
            ? c.table(
                ["Time (UTC)", "Bot", "Type", "Activity", "State", "Blocker"],
                state.events.map((e) => [
                  formatEpoch(e.timestamp_epoch),
                  BOT_LABELS[e.bot] || e.bot,
                  e.event_type,
                  e.activity || "—",
                  e.current_state || e.previous_state || "—",
                  e.blocker || "—",
                ]))
            : c.el("p", {class: "muted"}, "No events recorded."));
        } else {
          streamCard.replaceChildren(c.el("p", {class: "muted"},
            "No campaign has been bound to a run yet."));
        }

        // The model-assisted surface is reported from the Hermes bridge's
        // own status. A provider failure is surfaced, never hidden, and
        // never reported as a successful analysis.
        try {
          paintModel(await get("/api/hermes/status"));
        } catch (err) {
          modelCard.replaceChildren(c.el("p", {class: "muted"},
            "The Hermes console status is unavailable: " + err.message));
        }
        state.error = null;
      } catch (err) {
        state.error = err.message;
        c.toast(err.message, "bad");
      }
    }

    await load();
    const timer = setInterval(() => {
      if (!document.body.contains(container)) {
        clearInterval(timer);
        return;
      }
      load();
    }, POLL_MS);

    return () => clearInterval(timer);
  },
};
