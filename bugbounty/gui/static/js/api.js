/**
 * api.js — the GUI's only transport to the backend.
 *
 * Every backend call goes through `request()`.  There is deliberately no
 * second transport: no XMLHttpRequest alias, no EventSource, no WebSocket.
 * The UI cannot reach a target host even if a view tried, because the only
 * permitted destinations are same-origin `/api/*` routes served by the
 * loopback listener.
 *
 * Refusals are never flattened into a generic message (spec §38).  A backend
 * refusal arrives as `{status: "REFUSED", reason_code, detail, classification}`
 * and is surfaced to the caller as a structured `ApiError` so the view can
 * render the actual reason.
 */

export class ApiError extends Error {
  constructor(payload, httpStatus) {
    super(payload.detail || payload.reason_code || "BACKEND_REFUSED");
    this.name = "ApiError";
    this.httpStatus = httpStatus ?? 0;
    this.status = payload.status ?? "ERROR";
    this.reasonCode = payload.reason_code ?? "UNSPECIFIED";
    this.detail = payload.detail ?? "";
    this.classification = payload.classification ?? "";
    this.context = payload.context ?? null;
    this.refusal = payload.refusal ?? null;
  }

  /** True when the backend itself declined (not a transport fault). */
  get isRefusal() {
    return this.status === "REFUSED" || this.httpStatus >= 400;
  }

  /** Human sentence for toasts; views render the structured fields themselves. */
  get short() {
    if (this.reasonCode === "NETWORK_UNREACHABLE") return "Backend unreachable on loopback.";
    if (this.reasonCode === "MALFORMED_BODY") return "Request body was malformed.";
    return `${this.reasonCode}: ${this.detail}`.slice(0, 180);
  }
}

const TIMEOUT_MS = 30000;

/**
 * Perform one API call.  Always same-origin; the path must start with /api/.
 * @returns {Promise<any>} the `payload` field of the dispatch envelope.
 */
export async function request(path, {method = "GET", query = null, body = null, signal = null} = {}) {
  if (!path.startsWith("/api/")) {
    throw new ApiError({reason_code: "FORBIDDEN_PATH", detail: "only /api/* routes are callable"}, 0);
  }

  const url = new URL(path, window.location.origin);
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value === undefined || value === null || value === "") continue;
      if (Array.isArray(value)) {
        for (const item of value) url.searchParams.append(key, String(item));
      } else {
        url.searchParams.set(key, String(value));
      }
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  if (signal) signal.addEventListener("abort", () => controller.abort());

  let response, raw;
  try {
    response = await fetch(url, {
      method,
      headers: body !== null ? {"Content-Type": "application/json"} : {},
      body: body !== null ? JSON.stringify(body) : null,
      credentials: "same-origin",
      mode: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal: controller.signal,
    });
    raw = await response.text();
  } catch (err) {
    clearTimeout(timer);
    if (err.name === "AbortError") {
      throw new ApiError({reason_code: "TIMEOUT", detail: "backend did not answer within budget"}, 0);
    }
    throw new ApiError({reason_code: "NETWORK_UNREACHABLE", detail: String(err.message || err)}, 0);
  }
  clearTimeout(timer);

  let envelope;
  try {
    envelope = raw ? JSON.parse(raw) : {};
  } catch {
    throw new ApiError({reason_code: "MALFORMED_RESPONSE", detail: "backend returned non-JSON"}, response.status);
  }

  if (response.ok && envelope.status === "OK") {
    return envelope.payload ?? envelope;
  }

  // The backend refused, or a proxy shaped the error differently.  Never
  // invent a friendlier reason than the one given.
  throw new ApiError(
    envelope.payload ?? envelope,
    response.status || (envelope.status === "OK" ? 200 : 500),
  );
}

/** GET shorthand. */
export function get(path, query = null, opts = {}) {
  return request(path, {method: "GET", query, ...opts});
}

/** POST shorthand — the only mutation channel. */
export function post(path, body = null, opts = {}) {
  return request(path, {method: "POST", body, ...opts});
}

/**
 * Guarded fetch for static assets (the SPA shell itself).  This never targets
 * `/api/`; it is used only for bundled static files under the same origin.
 */
export async function staticText(path) {
  const response = await fetch(path, {cache: "no-store", credentials: "same-origin"});
  if (!response.ok) throw new ApiError({reason_code: "STATIC_MISSING", detail: path}, response.status);
  return response.text();
}
