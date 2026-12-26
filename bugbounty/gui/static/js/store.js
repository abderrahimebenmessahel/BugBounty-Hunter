/**
 * store.js — minimal reactive store.
 *
 * Holds only LOCAL UI state (spec §36 "LOCAL STATE CHANGE"): the theme, the
 * collapsed sidebar, the active program context, navigation state, and the
 * notification badge.  No security state is cached here — scope, authorization,
 * budget and capability are always read fresh from the backend on the view
 * that renders them, so a stale store value can never become an authority.
 */

const LS_KEY = "bbh-operator-ui-v1";

function loadPersisted() {
  try {
    const raw = window.localStorage.getItem(LS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function savePersisted(state) {
  try {
    window.localStorage.setItem(LS_KEY, JSON.stringify(state));
  } catch {
    /* storage unavailable (private mode, policy) — UI state is cosmetic */
  }
}

const listeners = new Set();

export const store = {
  _state: {
    theme: "dark",
    collapsed: false,
    programId: null,
    programLabel: null,
    navOpen: false,
    notifSeen: 0,
    ...loadPersisted(),
  },

  _persistKeys: ["theme", "collapsed", "programId", "programLabel", "notifSeen"],

  get state() {
    return this._state;
  },

  /** Replace a slice of state and notify subscribers. */
  set(patch) {
    this._state = {...this._state, ...patch};
    const persisted = {};
    for (const key of this._persistKeys) persisted[key] = this._state[key];
    savePersisted(persisted);
    for (const fn of listeners) {
      try { fn(this._state); } catch { /* a bad subscriber must not kill the UI */ }
    }
  },

  /** Subscribe to state changes; returns an unsubscribe function. */
  subscribe(fn) {
    listeners.add(fn);
    return () => listeners.delete(fn);
  },

  /** Apply the current theme to the document element. */
  applyTheme() {
    const theme = this._state.theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", theme);
  },

  /** Toggle dark/light and persist. */
  toggleTheme() {
    this.set({theme: this._state.theme === "light" ? "dark" : "light"});
    this.applyTheme();
  },
};

store.applyTheme();
