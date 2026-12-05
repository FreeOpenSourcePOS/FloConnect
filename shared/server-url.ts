// Server URL rules for the apps' "Advanced > Server URL" field (docs/design.md section 5).
// Dependency-free: copy into FloCafe and RevFlo. Uses only the standard `URL`.

export const DEFAULT_SERVER_ORIGIN = "https://connect.flo.best";

export type ServerUrlResult = { ok: true; origin: string; host: string } | { ok: false; reason: "empty" | "invalid" | "not_https" | "userinfo" | "not_bare_origin" | "ip_literal" | "localhost" };

/**
 * Accepts only a bare `https` origin: no userinfo, path, query or fragment, no IP literal,
 * no `localhost`, and no single-label, empty-label or trailing-dot host. Returns the normalised origin
 * (lower-case host, default port dropped).
 */
export function normalizeServerUrl(input: string): ServerUrlResult {
  const raw = input.trim();
  if (!raw) return { ok: false, reason: "empty" };
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { ok: false, reason: "invalid" };
  }
  if (u.protocol !== "https:") return { ok: false, reason: "not_https" };
  if (u.username || u.password) return { ok: false, reason: "userinfo" };
  if ((u.pathname !== "/" && u.pathname !== "") || u.search || u.hash || /[?#]/.test(raw)) return { ok: false, reason: "not_bare_origin" };
  const h = u.hostname.toLowerCase();
  if (h.startsWith(".") || h.endsWith(".") || h.includes("..")) return { ok: false, reason: "invalid" };
  if (h.startsWith("[") || /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || /^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+))*$/.test(h)) return { ok: false, reason: "ip_literal" };
  if (h === "localhost" || h.endsWith(".localhost") || !h.includes(".")) return { ok: false, reason: "localhost" };
  return { ok: true, origin: `https://${u.host.toLowerCase()}`, host: u.host.toLowerCase() };
}

/**
 * A scanned QR carries `h=<host>`. The phone proceeds silently only when it equals the default host or
 * the host in the user's own saved field; anything else needs an explicit confirmation first.
 */
export function qrHostNeedsConfirm(qrHost: string, savedOrigin: string | null): boolean {
  const h = qrHost.toLowerCase();
  const trusted = [new URL(DEFAULT_SERVER_ORIGIN).host];
  if (savedOrigin) {
    const n = normalizeServerUrl(savedOrigin);
    if (n.ok) trusted.push(n.host);
  }
  return !trusted.includes(h);
}

/** A stored token may be sent only to the origin saved with its store, never after a redirect. */
export function sameOrigin(storedOrigin: string, requestUrl: string): boolean {
  try {
    return new URL(requestUrl).origin === new URL(storedOrigin).origin;
  } catch {
    return false;
  }
}
