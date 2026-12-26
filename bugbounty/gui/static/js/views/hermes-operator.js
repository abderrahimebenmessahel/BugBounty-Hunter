/**
 * views/hermes-operator.js — the Hermes operator console.
 *
 * One screen drives one Hermes Agent interactive session (the same agent the
 * operator prompt turns into the research operator): start it with the
 * rotation prompt, watch its output stream live, and answer every blocker
 * — an API key, an email verification, an authorization — in the input box
 * right here, instead of switching to another application.
 *
 * The transport is the bridge daemon's file protocol, polled through the
 * loopback API (no WebSocket, no second channel — api.js is the only
 * transport, like every other view):
 *
 *   GET  /api/hermes/status   daemon + session state, liveness derived
 *   GET  /api/hermes/output   ANSI-cleaned output tail from a byte offset
 *   POST /api/hermes/start    queue a prompt for the daemon
 *   POST /api/hermes/input    relay one answer to the live session
 *   POST /api/hermes/stop     stop the session
 *
 * UPDATE DISCIPLINE — the load-bearing rule of this view:
 *
 * The poll rebuilds NOTHING. Every element is created once in render() and
 * updated in place: metrics via textContent, the output stream by appending
 * only new bytes, and structure (which panel is visible) only when the
 * session's ui_status actually changes. An earlier version tore the whole
 * view down every poll cycle, which destroyed the prompt textarea and the
 * answer box mid-typing — the console was literally un-typeable. Never
 * recreate an element the operator can type into.
 *
 * Honesty rules this view keeps:
 *   - "input_waiting" is INFERRED from output silence, and is labelled so;
 *     the stream is the authority.
 *   - "offline" means the bridge daemon is not running; it is not an error
 *     state and not a session — the remediation is shown.
 *   - the operator's typed input is redacted out of the output log by the
 *     daemon, so nothing secret is ever rendered from the stream.
 */

import {get, post} from "../api.js";
import * as c from "../components.js";

const POLL_MS = 2000;
const MODEL_STORE_KEY = "bbh-hermes-console-model";
const PROVIDER_STORE_KEY = "bbh-hermes-console-provider";
const APPROVE_STORE_KEY = "bbh-hermes-console-auto-approve";
const REASONING_STORE_KEY = "bbh-hermes-console-reasoning";
const PROMPT_MODE_STORE_KEY = "bbh-hermes-console-prompt-mode";

// Adaptive reasoning (the operator's design): mechanical phases run with
// reasoning OFF — the only setting a weak model can sustain; the chain
// test stalled 20 minutes in the free tier's thinking phase.  Judgment
// phases (adjudication, severity, the report) raise it.  The default is
// `none`: the fastest setting that still executes, and the operator
// raises it for the phases that need it.
const REASONING_OPTIONS = [
  ["none", "None — mechanical phases (default)"],
  ["minimal", "Minimal"],
  ["low", "Low"],
  ["medium", "Medium — judgment phases"],
  ["high", "High — final adjudication"],
];

const STATUS_TONES = {
  idle: "ok",
  starting: "warn",
  running: "accent",
  input_waiting: "warn",
  stopped: "muted",
  error: "danger",
  offline: "danger",
};

let pollTimer = null;
let outputOffset = 0;
let stickToBottom = true;
let paused = false;
let collapseRepeats = true;
let fontSize = 12;
let uiStatus = null;
let lastNoteAt = null;
let lastLineKey = "";
let lineBuffer = "";

/* -- small helpers ------------------------------------------------------- */

function remember(key, value) {
  try { localStorage.setItem(key, value); } catch { /* private mode */ }
}

function recall(key) {
  try { return localStorage.getItem(key) || ""; } catch { return ""; }
}

function sessionAge(startedAt, stoppedAt) {
  if (!startedAt) return "—";
  const start = Date.parse(startedAt);
  if (Number.isNaN(start)) return "—";
  const end = stoppedAt ? Date.parse(stoppedAt) : Date.now();
  if (Number.isNaN(end)) return "—";
  const seconds = Math.max(0, Math.round((end - start) / 1000));
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return m > 0 ? `${m}m ${s}s` : `${s}s`;
}

function isLive(ui) {
  return ui === "starting" || ui === "running" || ui === "input_waiting";
}

/* -- panels (each built once; only their contents update) ----------------- */

function buildStatusStrip(refs) {
  refs.statusLine = c.el("div", {
    class: "bbh-small",
    style: "display:flex;gap:14px;flex-wrap:wrap;align-items:center;color:var(--muted-foreground)",
  });
  refs.error = c.el("div", {class: "bbh-small", style: "color:var(--danger, #c0392b);display:none"});
  // The turn-stall warning: a live child silent for minutes inside a turn
  // (the free-model thinking stall).  Reported, never auto-killed.
  refs.stall = c.el("div", {
    class: "bbh-small",
    style: "display:none;margin-top:8px;padding:8px 10px;border-radius:6px;background:rgba(230,126,34,.12);border:1px solid rgba(230,126,34,.4);color:var(--foreground)",
  });
  refs.notesHost = c.el("div", {style: "display:none"});
  return c.el("div", {},
    refs.statusLine,
    refs.stall,
    refs.error,
    refs.notesHost);
}

function buildQuickStart(refs, startWith) {
  // The one-press flow: pick a program, press Run, and the session starts
  // with the kernel prompt + the program's own task (surface map, then
  // differential, then close) — reasoning none, auto-approve on.
  refs.programSelect = c.el("select", {
    id: "hermes-program",
    class: "bbh-input",
    "aria-label": "Program to run",
  });
  refs.programSelect.append(c.el("option", {value: "", text: "— choose a program —"}));
  refs.programStatus = c.el("div", {class: "bbh-small bbh-muted",
    text: "loading the program list…"});
  refs.runButton = c.button("Run this program", {
    variant: "primary",
    onClick: async () => {
      const handle = refs.programSelect.value;
      if (!handle) { c.toast("Choose a program first", "warn"); return; }
      refs.runButton.disabled = true;
      try {
        const task = await buildProgramTask(handle);
        if (!task) {
          c.toast("Could not build the program task", "danger", 6000);
          return;
        }
        // The kernel's authority MUST travel with the task: the prompt box
        // holds the pre-filled kernel, and the program task is the work
        // order appended to it.  Sending the task alone would run the agent
        // without the non-negotiables — the §1/§2 story is the whole point.
        // Read the prompt from the DOM by its stable id: this panel's refs
        // (quickRefs) hold no prompt element, and refs.prompt.value there
        // is a TypeError that fails silently.
        const promptBox = document.getElementById('hermes-prompt');
        const kernel = (promptBox && promptBox.value || '').trim();
        await startWith(kernel + "\n\n" + task);
      } catch (err) {
        c.toast(err.short || "Run refused", "danger", 6000);
      } finally {
        refs.runButton.disabled = false;
      }
    },
  });

  // Load the active+bounty programs into the picker.
  get("/api/programs").then((payload) => {
    const rows = (payload && payload.programs) || [];
    const active = rows.filter((p) => p.status === "active" && p.has_bounty);
    if (!active.length) {
      refs.programStatus.textContent =
        "no active bounty programs are ingested — ingest one first " +
        "(the rotation's §4A.1 fetches the open set).";
      return;
    }
    for (const p of active) {
      refs.programSelect.append(c.el("option", {
        value: p.program_id,
        text: `${p.name || p.program_id} — ${p.platform} (${p.in_scope_count || 0} in-scope assets)`,
      }));
    }
    refs.programStatus.textContent =
      active.length + " active bounty program(s) ingested.";
  }).catch((err) => {
    refs.programStatus.textContent = "the program list could not be read: " +
      (err.short || err);
  });

  // Resume: the SECOND one-press action — fetch the short continuation
  // prompt (operator_resume.md) and start with it.  It resumes from the
  // on-disk rotation journal instead of re-pasting the full prompt.
  refs.resumeButton = c.button("Resume", {
    variant: "default",
    onClick: async () => {
      refs.resumeButton.disabled = true;
      try {
        const resume = await get("/api/hermes/prompt", {kind: "resume"});
        if (!resume || !resume.text) {
          c.toast("No resume prompt published (operator_resume.md missing)", "warn");
          return;
        }
        await startWith(resume.text);
      } catch (err) {
        c.toast(err.short || "Resume refused", "danger", 6000);
      } finally {
        refs.resumeButton.disabled = false;
      }
    },
  });

  return c.el("div", {class: "bbh-card"},
    c.el("div", {class: "bbh-card-body"},
      c.el("div", {style: "display:flex;gap:12px;align-items:center;flex-wrap:wrap"},
        c.el("span", {class: "bbh-small bbh-muted", text: "Run:"}),
        refs.programSelect,
        refs.runButton,
        refs.resumeButton),
      c.el("div", {class: "bbh-small bbh-muted", style: "margin-top:8px",
        text: "Starts the session with the operator kernel + the program's work order: surface map → credential → differential → honest close. Reasoning runs at none; raise it in Advanced below for judgment phases. The agent asks only for what it genuinely cannot obtain."}),
      refs.programStatus));
}

// The task built for one program: the kernel's authority plus the program's
// own work order.  The commands are the sanctioned tools, in the order the
// rotation prompt's §4A.2 prescribes.
async function buildProgramTask(handle) {
  const program = await get(`/api/programs/${handle}`).catch(() => null);
  const name = (program && program.name) || handle;
  return [
    "Run program " + name + " (" + handle + ") end to end, per the kernel.",
    "",
    "1. QUEUE phase: confirm " + handle + " is READY_NOW (surface exists, ",
    "   principals resolvable per the credential module).",
    "2. RECON: py -B tools/program_surface_map.py " + handle,
    "   — mines the program's own hosts and bundles only; record the map.",
    "3. CREDENTIAL: resolve every credential the program needs per the",
    "   credential module (env, vault, mail.tm self-registration).",
    "4. EXECUTE + DIFFERENTIAL: if two principals resolve, run",
    "   py -B tools/two_principal_differential.py " + handle + " \\",
    "       --principal-a-env <ENV_A> --principal-b-env <ENV_B> \\",
    "       --endpoint <the endpoint the surface map found>",
    "   then the bounded mutation channel for the decisive cells.",
    "5. ADJUDICATE per the adjudicate module; write the journal entry;",
    "   close the program honestly (a documented blocker is a clean",
    "   outcome, a weak finding is not).",
    "",
    "Terminate on a CONFIRMED finding (write the report) or a documented",
    "terminal blocker. Never fabricate; never widen scope.",
  ].join("\n");
}

function buildStartPanel(refs) {
  refs.prompt = c.el("textarea", {
    id: "hermes-prompt",
    class: "bbh-input",
    rows: "8",
    placeholder: "You are the SOLE OPERATOR of the BugBounty-Hunter research pipeline…",
    style: "font-family:var(--mono, monospace);font-size:12px;resize:vertical",
    "aria-label": "Operator prompt",
  });

  // The prompt mode: KERNEL (the small initial paste — the free model can
  // carry it; the agent reads phase modules from disk) or FULL (the
  // original 49 KB).  The kernel is the default: the chain test proved the
  // free model cannot sustain a 49 KB context through its thinking phase.
  refs.promptMode = c.el("select", {
    id: "hermes-prompt-mode",
    class: "bbh-input",
    style: "max-width:340px",
    "aria-label": "Prompt mode",
  });
  refs.promptMode.append(c.el("option", {
    value: "kernel", text: "Kernel (9 KB — the agent reads phase modules from disk)"}));
  refs.promptMode.append(c.el("option", {
    value: "full", text: "Full prompt (49 KB — everything in context)"}));
  refs.promptMode.value = recall(PROMPT_MODE_STORE_KEY) || "kernel";
  refs.promptMode.addEventListener("change", () => {
    remember(PROMPT_MODE_STORE_KEY, refs.promptMode.value);
    refs.reloadPrompt && refs.reloadPrompt();
  });
  refs.cwd = c.input("Working directory (the project)", "", {
    attrs: {id: "hermes-cwd", "aria-label": "Working directory"}});
  refs.model = c.input("Model (required on this host)", recall(MODEL_STORE_KEY), {
    attrs: {id: "hermes-model", "aria-label": "Model"}});
  refs.provider = c.input("Provider (optional)", recall(PROVIDER_STORE_KEY), {
    attrs: {id: "hermes-provider", "aria-label": "Provider"}});
  // Remember the model/provider so the next session needs no retyping.
  refs.model.addEventListener("change", () => remember(MODEL_STORE_KEY, refs.model.value.trim()));
  refs.provider.addEventListener("change", () => remember(PROVIDER_STORE_KEY, refs.provider.value.trim()));

  // Auto-approve: the operator prompt IS the authorization. With it, the
  // REPL's dangerous-command gate takes the deterministic path, so the
  // agent never stalls on a select prompt this console cannot answer (it
  // wants arrow keys, not text). Default ON for a prompt-driven session;
  // the operator can turn it off per session.
  refs.autoApprove = c.el("input", {
    type: "checkbox", checked: true,
    onChange: (e) => remember(APPROVE_STORE_KEY, e.target.checked ? "1" : "0"),
  });
  refs.autoApprove.checked = recall(APPROVE_STORE_KEY) !== "0";

  // Adaptive reasoning: the operator's design — mechanical phases with
  // reasoning OFF (the chain test proved a weak model cannot sustain the
  // thinking phase), judgment phases raised.  Remembered per browser.
  refs.reasoning = c.el("select", {
    id: "hermes-reasoning",
    class: "bbh-input",
    "aria-label": "Reasoning effort for this session",
    onChange: () => remember(REASONING_STORE_KEY, refs.reasoning.value),
  });
  for (const [value, label] of REASONING_OPTIONS) {
    refs.reasoning.append(c.el("option", {value, text: label}));
  }
  refs.reasoning.value = recall(REASONING_STORE_KEY) || "none";

  // A file picker: load the prompt from disk instead of pasting 40 KB.
  refs.fileInput = c.el("input", {
    type: "file", accept: ".md,.txt,.json,.prompt",
    style: "display:none", "aria-label": "Load a prompt file",
  });
  refs.fileInput.addEventListener("change", (event) => {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      refs.prompt.value = String(reader.result || "");
      c.toast(`Loaded ${file.name} (${file.size} bytes)`, "ok");
    };
    reader.onerror = () => c.toast("Could not read the file", "danger");
    reader.readAsText(file);
    event.target.value = ""; // allow picking the same file again
  });

  // Start with the text currently in the box (full or resume — whichever
  // the operator loaded). Shared by the Start and Resume buttons AND the
  // quick-start Run button, so it MUST be attached to refs: a local const
  // is invisible to buildQuickStart (the first version of this bug made
  // Run fail silently with a toast).
  refs.startWith = async (promptText) => {
    const prompt = String(promptText || "").trim();
    if (!prompt) { c.toast("The operator prompt is required", "warn"); return; }
    const body = {
      prompt,
      cwd: refs.cwd.value.trim(),
      model: refs.model.value.trim(),
      provider: refs.provider.value.trim(),
      auto_approve: refs.autoApprove.checked,
      reasoning: refs.reasoning.value,
    };
    remember(MODEL_STORE_KEY, body.model);
    remember(PROVIDER_STORE_KEY, body.provider);
    try {
      const result = await post("/api/hermes/start", body);
      c.toast(`Session queued: ${result.prompt_label}`, "ok");
    } catch (err) {
      c.toast(err.short || "Start refused", "danger", 6000);
    }
  };
  const startWith = refs.startWith;

  refs.startButton = c.button("Start session", {
    variant: "primary",
    onClick: async () => { refs.startButton.disabled = true; try { await startWith(refs.prompt.value); } finally { refs.startButton.disabled = false; } },
  });

  // Where the current prompt text came from (set by the pre-fill in render).
  refs.source = c.el("div", {class: "bbh-small bbh-muted", style: "display:none;margin-top:6px"});

  // Reload the prompt per the selected mode (kernel vs full).  The agent's
  // manual edits win: a non-empty box is never overwritten.
  refs.reloadPrompt = async () => {
    const kind = refs.promptMode.value === "full" ? "" : "kernel";
    try {
      const published = await get("/api/hermes/prompt", kind ? {kind} : null);
      if (published && published.exists && published.text) {
        refs.prompt.value = published.text;
        refs.source.textContent = "loaded " + published.path + " (" +
          published.bytes + " bytes) — edit freely, or load another file over it";
        refs.source.style.display = "";
      }
    } catch (err) {
      refs.source.textContent = "could not load the " + (kind || "full") +
        " prompt: " + (err.short || err);
      refs.source.style.display = "";
    }
  };

  // Everything the operator touches RARELY lives here, collapsed by
  // default: the one-press flow needs none of it.  A <details> disclosure
  // keeps it one click away without cluttering the face.
  const advanced = c.el("details", {class: "bbh-card", style: "margin-top:14px"},
    c.el("summary", {
      class: "bbh-small",
      style: "cursor:pointer;padding:10px 14px;color:var(--muted-foreground)",
      text: "Advanced — prompt, model & session settings",
    }),
    c.el("div", {class: "bbh-card-body", style: "border-top:1px solid var(--border)"},
      c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:10px",
        text: "The prompt is pre-filled from the published file (operator_prompt.md) — you never paste it again. It is pasted as one message. Never type credentials into the prompt — when the agent needs one it asks, and you answer in the input box below, where the value is redacted from the log."}),
      refs.prompt,
      refs.source,
      c.el("div", {style: "display:flex;gap:10px;align-items:center;margin:10px 0;flex-wrap:wrap"},
        refs.promptMode,
        c.button("Load prompt file…", {small: true, onClick: () => refs.fileInput.click()}),
        refs.fileInput),
      c.el("div", {class: "bbh-grid", "data-cols": "4"},
        refs.cwd, refs.model, refs.provider, refs.reasoning),
      c.el("label", {class: "bbh-small", style: "display:flex;gap:8px;align-items:flex-start;margin-top:10px;cursor:pointer"},
        refs.autoApprove,
        c.el("span", {},
          c.el("span", {style: "font-weight:600", text: "Auto-approve the session's commands"}),
          c.el("span", {class: "bbh-muted", style: "display:block",
            text: "The operator prompt is itself the authorization, so the dangerous-command gate runs in deterministic mode and the agent never stalls on an approval prompt this console cannot answer. Uncheck to keep the interactive gate."}))),
      c.el("div", {style: "margin-top:12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap"},
        refs.startButton,
        c.el("span", {class: "bbh-small bbh-muted",
          text: "Model is required on this host — the configured default 404s on the provider."}))));
  return advanced;
}

function buildConsole(refs) {
  refs.output = c.el("pre", {
    id: "hermes-output",
    class: "bbh-code",
    style: "max-height:52vh;min-height:220px;overflow:auto;white-space:pre-wrap;word-break:break-word;line-height:1.45",
  });
  refs.output.style.fontSize = `${fontSize}px`;

  refs.autoScroll = c.el("input", {type: "checkbox", checked: stickToBottom,
    onChange: (e) => { stickToBottom = e.target.checked; }});
  refs.collapse = c.el("input", {type: "checkbox", checked: collapseRepeats,
    onChange: (e) => { collapseRepeats = e.target.checked; }});
  refs.pauseButton = c.button("Pause", {
    small: true,
    onClick: () => {
      paused = !paused;
      refs.pauseButton.textContent = paused ? "Resume" : "Pause";
      refs.pauseButton.dataset.variant = paused ? "warn" : "default";
    },
  });
  refs.copyButton = c.button("Copy", {small: true, onClick: async () => {
    const text = refs.output.textContent || "";
    if (!text) { c.toast("Nothing to copy yet", "warn"); return; }
    try {
      await navigator.clipboard.writeText(text);
      c.toast(`Copied ${text.length} characters`, "ok");
    } catch {
      c.toast("Clipboard refused — select the text and copy manually", "warn", 6000);
    }
  }});
  refs.clearButton = c.button("Clear", {small: true, onClick: () => {
    refs.output.textContent = "";
    lineBuffer = "";
    lastLineKey = "";
    // Keep the offset where it is: the next poll appends only new output.
    c.toast("View cleared — new output will keep streaming", "ok", 2500);
  }});

  refs.output.addEventListener("scroll", () => {
    const atBottom = refs.output.scrollTop + refs.output.clientHeight
                     >= refs.output.scrollHeight - 40;
    if (!atBottom && stickToBottom) {
      stickToBottom = false;
      refs.autoScroll.checked = false;
    } else if (atBottom && !stickToBottom) {
      stickToBottom = true;
      refs.autoScroll.checked = true;
    }
  });

  const toggle = (input, label) => c.el("label",
    {class: "bbh-small", style: "display:flex;gap:6px;align-items:center;cursor:pointer"},
    input, c.el("span", {text: label}));

  return c.el("div", {class: "bbh-card"},
    c.el("div", {class: "bbh-card-body"},
      c.el("div", {class: "bbh-toolbar", style: "margin-bottom:8px;flex-wrap:wrap;gap:8px;align-items:center"},
        refs.pauseButton, refs.copyButton, refs.clearButton,
        toggle(refs.autoScroll, "stick"),
        toggle(refs.collapse, "collapse repeats")),
      refs.output));
}

function buildInputPanel(refs) {
  refs.field = c.el("textarea", {
    id: "hermes-answer",
    class: "bbh-input",
    rows: "2",
    placeholder: "Type the answer and press Enter (Shift+Enter for a new line)",
    style: "resize:vertical;font-size:13px",
    "aria-label": "Answer for the agent",
  });
  refs.counter = c.el("span", {class: "bbh-small bbh-muted", text: "0 chars"});
  refs.field.addEventListener("input", () => {
    refs.counter.textContent = `${refs.field.value.length} chars`;
  });

  const send = async () => {
    const text = refs.field.value;
    if (!text.trim()) return;
    refs.field.value = "";
    refs.counter.textContent = "0 chars";
    try {
      await post("/api/hermes/input", {text});
      c.toast("Answer relayed to the session", "ok", 2000);
    } catch (err) {
      c.toast(err.short || "Input refused", "danger", 6000);
      refs.field.value = text; // never silently lose a typed answer
    }
  };
  refs.field.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      send();
    }
  });
  refs.send = c.button("Send", {variant: "primary", onClick: send});
  refs.stop = c.button("Stop session", {onClick: async () => {
    try {
      await post("/api/hermes/stop", {});
      c.toast("Stop queued for the session", "ok", 2500);
    } catch (err) {
      c.toast(err.short || "Stop refused", "danger", 6000);
    }
  }});

  refs.hint = c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:10px",
    text: "When the agent asks for something it cannot obtain — a verification code, an API key, a login — type it here and press Enter. Never type credentials into the prompt."});
  refs.waitingBadge = c.el("span", {style: "display:none;margin-left:8px"},
    c.badge("waiting (inferred)", "warn"));

  return c.section("Answer the agent",
    c.el("div", {class: "bbh-card"},
      c.el("div", {class: "bbh-card-body"},
        c.el("div", {style: "display:flex;align-items:center"},
          refs.hint, refs.waitingBadge),
        c.el("div", {style: "display:flex;gap:10px;align-items:flex-start;margin-top:8px"},
          refs.field,
          c.el("div", {style: "display:flex;flex-direction:column;gap:8px"},
            refs.send, refs.stop)),
        c.el("div", {style: "display:flex;justify-content:space-between;margin-top:6px"},
          refs.counter,
          c.el("span", {class: "bbh-small bbh-muted",
            text: "The value is relayed to the session and redacted from the output log. It is never written to any report or artifact."})))));
}

/* -- in-place painters ----------------------------------------------------- */

function updateStatusStrip(refs, status) {
  const daemon = status.daemon || {};
  const session = status.session || {};
  const waiting = status.waiting_for_input || {};
  const ui = status.ui_status || "offline";
  const age = daemon.heartbeat_age_seconds;

  refs.error.style.display = "none";
  // One compact line: the operator needs the state, not a metric grid.
  // Badge first, then the facts, separated by a middle dot.
  const bits = [];
  bits.push(c.badge(ui, STATUS_TONES[ui] || "muted"));
  if (ui === "offline") {
    bits.push("the bridge daemon is not running — start the console with `bbh gui`");
  } else {
    if (age !== null && age !== undefined) bits.push(`hb ${age}s`);
    if (session.started_at) {
      bits.push(sessionAge(session.started_at, session.stopped_at));
      if (session.prompt_label) bits.push(session.prompt_label);
    } else {
      bits.push("no session");
    }
    bits.push(session.model || "default model");
    bits.push(`${status.output_size_bytes || 0} bytes`);
    if (waiting.inferred) {
      bits.push(`waiting (inferred) ${waiting.silence_seconds || 0}s`);
    }
  }
  refs.statusLine.textContent = "";
  bits.forEach((bit, index) => {
    refs.statusLine.append(bit);
    if (index < bits.length - 1) refs.statusLine.append(" · ");
  });
  // Crash auto-recovery, surfaced: the daemon respawns a crashed child
  // (up to a retry cap) — the operator must see it is recovering, not
  // dead. The retry count rides on the daemon status.
  const retries = (daemon.crash_retries || 0);
  if (retries > 0) {
    refs.statusLine.append(" · ");
    refs.statusLine.append(c.badge("crash recovery " + retries + "/" + (daemon.max_crash_retries || 3), "warn"));
  }

  // The turn-stall watchdog, surfaced honestly: a live child silent for
  // minutes inside a turn is stuck in its reasoning phase (the free-model
  // stall).  But the same silence also means a FINISHED turn waiting at
  // the prompt — the operator checks the stream to tell which.  Reported,
  // never auto-killed — the operator decides.
  if (status.turn_stall_since) {
    refs.stall.style.display = "block";
    refs.stall.textContent =
      `⚠ no output for 5+ minutes (since ${status.turn_stall_since}) — ` +
      `either the model is stuck in its reasoning phase, or the turn finished ` +
      `and the session is idle. Check the stream: if the last line is a complete ` +
      `answer and the ❯ prompt is visible, the session is idle — send the next ` +
      `input, lower the reasoning effort, change the model, or stop. Nothing was auto-killed.`;
  } else {
    refs.stall.style.display = "none";
  }

  if (daemon.error) {
    refs.error.style.display = "block";
    refs.error.textContent = `daemon error: ${daemon.error}`;
  }

  // Notes only change when the daemon records a new one; rebuild then only.
  const notes = (daemon.notes || []).slice(-5).reverse();
  const newest = notes.length ? notes[0].at : null;
  if (newest !== lastNoteAt) {
    lastNoteAt = newest;
    refs.notesHost.innerHTML = "";
    if (notes.length) {
      refs.notesHost.append(c.el("div", {style: "margin-top:16px"},
        c.card("Recent daemon notes", c.timeline(notes.map((n) => ({
          timestamp: n.at,
          title: "daemon",
          detail: n.note,
          provenance: "DETERMINISTIC",
        }))))));
    }
  }
}

function paintStatusError(refs, err) {
  refs.daemon.set("offline", "the loopback API did not answer", "danger");
  refs.error.style.display = "block";
  refs.error.textContent = err.short || String(err.message || err);
}

function updateInputPanel(refs, status) {
  const waiting = status.waiting_for_input || {};
  const live = status.ui_status === "running" || status.ui_status === "input_waiting";
  refs.field.disabled = !live;
  refs.send.disabled = !live;
  refs.waitingBadge.style.display = waiting.inferred ? "inline" : "none";
  refs.hint.textContent = waiting.inferred
    ? "The agent appears to be waiting (no output for a while — an inference; the stream above is the authority). If it asked a question, answer it here."
    : live
      ? "The session is working. When it asks for something — an API key, an email, an authorization — answer here."
      : "No session is running.";
}

/** Structure changes ONLY on a ui_status transition — never per poll. */
function applyStructure(ui, parts) {
  const live = isLive(ui);
  // The one-press face stays constant: the run bar, the stream and the
  // answer box are ALWAYS visible — the operator never has to hunt for
  // the control they need.  What changes with liveness is only the
  // ANSWER BOX's hint and the run bar's buttons being disabled while a
  // session is already live (one session at a time).
  parts.inputPanel.style.display = live ? "" : "";
  if (!live) {
    // Leaving a session: clear a half-typed answer so the next session
    // starts clean (the prompt textarea is deliberately KEPT).
    parts.inputRefs.field.value = "";
    parts.inputRefs.counter.textContent = "0 chars";
  }
  // One session at a time: the run controls are disabled while one runs.
  if (parts.quickRefs.runButton) {
    parts.quickRefs.runButton.disabled = live;
  }
  if (parts.quickRefs.resumeButton) {
    parts.quickRefs.resumeButton.disabled = live;
  }
}

/* -- the output stream ------------------------------------------------------ */

async function appendOutput(refs) {
  let chunk;
  try {
    chunk = await get("/api/hermes/output", {offset: outputOffset});
  } catch {
    return; // a transient poll miss is not worth interrupting the console
  }
  if (chunk.reset) {
    refs.output.textContent = "";
    outputOffset = 0;
    lineBuffer = "";
    lastLineKey = "";
  }
  if (chunk.text) {
    lineBuffer += chunk.text;
    let cut;
    while ((cut = lineBuffer.indexOf("\n")) !== -1) {
      const line = lineBuffer.slice(0, cut);
      lineBuffer = lineBuffer.slice(cut + 1);
      emitLine(refs.output, line);
    }
    // Bound the DOM: the stream can run for hours.
    while (refs.output.textContent.length > 400000) {
      const firstBreak = refs.output.textContent.indexOf("\n", 100000);
      refs.output.textContent = firstBreak === -1 ? "" : refs.output.textContent.slice(firstBreak + 1);
    }
  }
  outputOffset = chunk.offset;
  if (stickToBottom) refs.output.scrollTop = refs.output.scrollHeight;
}

function emitLine(pre, line) {
  const key = line.trim();
  if (!key) {
    pre.append(document.createTextNode("\n"));
    return;
  }
  if (collapseRepeats && key === lastLineKey) return;
  lastLineKey = key;
  pre.append(document.createTextNode(line + "\n"));
}

function flushLineBuffer(pre) {
  if (!lineBuffer) return;
  emitLine(pre, lineBuffer);
  lineBuffer = "";
}

/* -- the view ---------------------------------------------------------------- */

export default {
  title: "Hermes Console",

  async render(container, params, ctx) {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    outputOffset = 0;
    stickToBottom = true;
    paused = false;
    collapseRepeats = true;
    fontSize = 12;
    uiStatus = null;
    lastNoteAt = null;
    lastLineKey = "";
    lineBuffer = "";
    container.innerHTML = "";
    container.append(c.pageHead("Hermes Console",
      "Pick a program and press Run — or Resume to continue from the rotation journal. The session's stream is below; answer the agent in the box underneath it.",
      [c.button("Refresh", {icon: "replay", small: true, onClick: () => paint()})]));

    const statusRefs = {};
    const startRefs = {};
    const quickRefs = {};
    const consoleRefs = {};
    const inputRefs = {};
    const statusCard = buildStatusStrip(statusRefs);
    const quickStart = buildQuickStart(quickRefs, (task) =>
      startRefs.startWith(task));
    const consoleCard = buildConsole(consoleRefs);
    const inputPanel = buildInputPanel(inputRefs);
    const advancedPanel = buildStartPanel(startRefs);
    // The one-press face: status → run bar → stream → answer → advanced.
    // Everything the operator touches rarely sits below, collapsed.
    container.append(statusCard, quickStart, consoleCard, inputPanel, advancedPanel);

    // Pre-fill the operator prompt from the published file per the selected
    // mode: the console must never require the operator to paste a 40 KB
    // prompt again.  Only when the box is empty, so a manual edit always
    // wins.  The route always answers 200; exists:false carries the reason.
    let published;
    try {
      const kind = startRefs.promptMode.value === "full" ? "" : "kernel";
      published = await get("/api/hermes/prompt", kind ? {kind} : null);
    } catch (err) {
      published = null;
    }
    if (published && published.exists && published.text
        && !startRefs.prompt.value.trim()) {
      startRefs.prompt.value = published.text;
      startRefs.source.textContent =
        "pre-filled from " + published.path + " (" + published.bytes +
        " bytes) — edit freely, or load another file over it";
      startRefs.source.style.display = "";
    } else {
      startRefs.source.textContent =
        (published && published.reason)
          ? "no operator prompt available — " + published.reason
          : "no operator prompt file was published — load one with the " +
            "button below, or restart with: bbh gui --prompt-file <path>";
      startRefs.source.style.display = "";
    }

    const parts = {quickRefs, inputPanel, inputRefs};
    applyStructure("__none__", parts); // idle baseline: run controls enabled

    // The CLI-published defaults pre-fill the session settings when the
    // browser holds no remembered value — switching providers is one
    // `bbh gui --model X` command, never a retype.
    try {
      const status = await get("/api/hermes/status");
      const defaults = (status && status.console_defaults) || {};
      if (defaults.model && !recall(MODEL_STORE_KEY)) {
        startRefs.model.value = defaults.model;
      }
      if (defaults.provider && !recall(PROVIDER_STORE_KEY)) {
        startRefs.provider.value = defaults.provider;
      }
      if (defaults.reasoning && !recall(REASONING_STORE_KEY)) {
        startRefs.reasoning.value = defaults.reasoning;
      }
    } catch (err) { /* the defaults are a convenience, never a blocker */ }

    let firstPaint = true;
    const paint = async () => {
      // Self-healing: if the operator navigated away, stop polling.
      if (!container.isConnected) {
        clearInterval(pollTimer);
        pollTimer = null;
        return;
      }
      if (paused) return;
      let status;
      try {
        status = await get("/api/hermes/status");
      } catch (err) {
        paintStatusError(statusRefs, err);
        return;
      }
      if (firstPaint) {
        // Opening the console mid-session starts at the live tail (like
        // tail -f), not a replay of everything written before it opened;
        // with no live session the last session's output is history worth
        // showing, so it starts from the beginning.
        if (isLive(status.ui_status)) {
          outputOffset = status.output_size_bytes || 0;
        }
        firstPaint = false;
      }
      updateStatusStrip(statusRefs, status);
      if (status.ui_status !== uiStatus) {
        if (uiStatus !== null && !isLive(status.ui_status)) {
          flushLineBuffer(consoleRefs.output);
        }
        applyStructure(status.ui_status, parts);
        uiStatus = status.ui_status;
      }
      updateInputPanel(inputRefs, status);
      await appendOutput(consoleRefs);
    };

    await paint();
    pollTimer = setInterval(paint, POLL_MS);
  },
};
