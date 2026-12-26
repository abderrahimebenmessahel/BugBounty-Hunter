/**
 * Behavioral smoke for the console's one-press flow (jsdom + fake backend).
 *
 * Drives the operator's actual click path: render the view, wait for the
 * program picker to fill, choose a program, press "Run this program" — and
 * verify the start POST carries the KERNEL + the program's task + reasoning
 * none + auto_approve + the chosen model.  It caught three real bugs on its
 * first run (a startWith invisible to the Run button, a task sent without
 * the kernel, and a TypeError on the wrong refs object), so it is kept as
 * a regression guard.
 *
 * Run:  node tools/console_quickstart_smoke.mjs     (from the repo root)
 */
import { JSDOM } from 'jsdom';

const dom = new JSDOM('<!doctype html><html><body><div id="view"></div></body></html>', {
  url: 'http://127.0.0.1:7431/',
});
global.window = dom.window;
global.document = dom.window.document;
global.localStorage = dom.window.localStorage;

const PROGRAMS = {
  programs: [
    {program_id: 'tinder', name: 'Tinder', platform: 'hackerone', status: 'active', has_bounty: true, in_scope_count: 5},
    {program_id: 'vercel', name: 'Vercel', platform: 'hackerone', status: 'active', has_bounty: true, in_scope_count: 3},
    {program_id: 'closed-one', name: 'Closed', platform: 'hackerone', status: 'closed', has_bounty: false, in_scope_count: 0},
  ],
};
const KERNEL = '# OPERATOR KERNEL\n\nthe non-negotiables\n';
// The model under test: the console must be model-agnostic, so this
// smoke uses whatever model the CLI publishes in console_defaults —
// step-5-preview, longcat, or any other.  The assertions below check
// the chosen model travels with the run, not a hardcoded one.
const MODEL = 'meituan/longcat-2.5-preview:free';
const posted = [];

global.fetch = async (url, opts) => {
  const u = String(url);
  const body = opts && opts.body ? JSON.parse(opts.body) : null;
  if (u.includes('/api/programs') && !u.includes('/api/programs/')) {
    return jsonOk(PROGRAMS);
  }
  if (u.includes('/api/programs/')) {
    return jsonOk({program_id: 'tinder', name: 'Tinder'});
  }
  if (u.includes('/api/hermes/prompt')) {
    return jsonOk({exists: true, kind: 'kernel', text: KERNEL, path: 'C:/repo/prompts/kernel.md', bytes: KERNEL.length});
  }
  if (u.includes('/api/hermes/status')) {
    return jsonOk({
      ui_status: 'idle', output_size_bytes: 0,
      daemon: {}, session: {}, waiting_for_input: {},
      console_defaults: {model: MODEL, provider: '', reasoning: 'none'},
    });
  }
  if (u.includes('/api/hermes/start')) {
    posted.push(body);
    return jsonOk({prompt_label: 'run', start_nonce: 'n1'});
  }
  if (u.includes('/api/hermes/output')) {
    return jsonOk({text: '', offset: 0, reset: false});
  }
  return jsonOk({});
};

function jsonOk(payload) {
  const envelope = Object.assign({status: 'OK', classification: 'READ-ONLY'}, payload);
  return {ok: true, status: 200, json: async () => envelope, text: async () => JSON.stringify(envelope)};
}

const view = (await import('../bugbounty/gui/static/js/views/hermes-operator.js')).default;
const container = document.getElementById('view');
document.body.append(container);
await view.render(container, {}, {});
await new Promise(r => setTimeout(r, 600)); // let the program list load

const checks = [];
function check(name, ok) { checks.push([name, ok]); }

const select = document.getElementById('hermes-program');
check('program picker exists', !!select);
const options = select ? Array.from(select.options).map(o => o.value) : [];
check('only ACTIVE BOUNTY programs are offered (closed-one excluded)',
  options.includes('tinder') && options.includes('vercel') && !options.includes('closed-one'));

const model = document.getElementById('hermes-model');
const reasoning = document.getElementById('hermes-reasoning');
check('model pre-filled from the CLI defaults', model && model.value === MODEL);
check('reasoning defaults to none', reasoning && reasoning.value === 'none');

const promptBox = document.getElementById('hermes-prompt');
check('kernel prompt pre-filled', promptBox && promptBox.value.includes('OPERATOR KERNEL'));

// The one press: choose tinder, click Run.
if (select) {
  select.value = 'tinder';
  const buttons = Array.from(container.querySelectorAll('button'));
  const run = buttons.find(b => /Run this program/i.test(b.textContent || ''));
  check('Run button exists', !!run);
  if (run) {
    run.click();
    await new Promise(r => setTimeout(r, 2500));
    check('Run posted exactly one start', posted.length === 1);
    if (posted.length === 1) {
      const p = posted[0];
      check('the task carries the kernel authority',
        p.prompt.includes('OPERATOR KERNEL') && p.prompt.includes('Run program Tinder'));
      check('the task prescribes the sanctioned tools in order',
        p.prompt.includes('program_surface_map.py tinder')
        && p.prompt.includes('two_principal_differential.py tinder'));
      check('reasoning none travels with the run', p.reasoning === 'none');
      check('auto_approve travels with the run', p.auto_approve === true);
      check('the chosen model travels with the run', p.model === MODEL);
    }
  }
}

let failed = 0;
for (const [name, ok] of checks) {
  console.log((ok ? 'PASS' : 'FAIL') + '  ' + name);
  if (!ok) failed++;
}
console.log(failed === 0 ? '\nALL PASS' : '\nFAILED');
process.exit(failed ? 1 : 0);
