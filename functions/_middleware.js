/**
 * pages-gate: password-protect a Cloudflare Pages site with one file.
 * https://github.com/velutinous/pages-gate
 *
 * Drop this file into `functions/_middleware.js`, set GATE_PASSWORD in your
 * Pages project's environment variables, and deploy. That's it.
 *
 * Environment variables:
 *   GATE_PASSWORD   (required) The password visitors must enter.
 *   GATE_SECRET     (optional) Key used to sign session cookies. Defaults to
 *                   the password, so changing the password logs everyone out.
 *   GATE_TITLE      (optional) Heading on the login page. Default: "Protected".
 *   GATE_HOURS      (optional) How long a session lasts. Default: 168 (7 days).
 *   GATE_PUBLIC     (optional) Comma-separated path prefixes that stay public,
 *                   e.g. "/robots.txt,/assets/,/api/webhook".
 *   GATE_ACCENT     (optional) Accent color for the login page. Default: #7F5AF0.
 *
 * MIT License.
 */

const COOKIE = "__gate";
const LOGIN_PATH = "/__gate/login";
const LOGOUT_PATH = "/__gate/logout";
const FAIL_DELAY_MS = 600;

const encoder = new TextEncoder();

function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function hmac(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return b64url(await crypto.subtle.sign("HMAC", key, encoder.encode(message)));
}

/** Compare two strings without leaking where they differ. */
async function safeEqual(a, b, secret) {
  const [ha, hb] = await Promise.all([hmac(secret, "cmp:" + a), hmac(secret, "cmp:" + b)]);
  let diff = ha.length ^ hb.length;
  for (let i = 0; i < Math.min(ha.length, hb.length); i++) diff |= ha.charCodeAt(i) ^ hb.charCodeAt(i);
  return diff === 0;
}

function readCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}

export async function makeToken(secret, expiresAt) {
  const exp = String(expiresAt);
  return `${exp}.${await hmac(secret, "session:" + exp)}`;
}

export async function verifyToken(secret, token, now = Date.now()) {
  if (!token) return false;
  const dot = token.indexOf(".");
  if (dot < 1) return false;
  const exp = token.slice(0, dot);
  if (!/^\d+$/.test(exp) || Number(exp) <= now) return false;
  return safeEqual(token, await makeToken(secret, exp), secret);
}

/** Only allow redirects back to a path on this site. */
export function safeRedirect(value) {
  if (typeof value !== "string" || !value.startsWith("/") || value.startsWith("//") || value.includes("\\")) {
    return "/";
  }
  if (value.startsWith("/__gate/")) return "/";
  return value;
}

function config(env) {
  const password = env.GATE_PASSWORD;
  return {
    password,
    secret: env.GATE_SECRET || password,
    title: env.GATE_TITLE || "Protected",
    hours: Number(env.GATE_HOURS) > 0 ? Number(env.GATE_HOURS) : 168,
    publicPaths: (env.GATE_PUBLIC || "")
      .split(",")
      .map((p) => p.trim())
      .filter(Boolean),
    accent: /^#[0-9a-fA-F]{3,8}$/.test(env.GATE_ACCENT || "") ? env.GATE_ACCENT : "#7F5AF0",
  };
}

const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

export function loginPage({ title, accent, redirect, error }) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${escapeHtml(title)}</title>
<style>
  :root { --accent: ${accent}; }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px;
    font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #e6e6f0;
    background: radial-gradient(circle at 20% 10%, color-mix(in srgb, var(--accent) 35%, transparent), transparent 45%),
                radial-gradient(circle at 80% 90%, #2cb67d40, transparent 45%), #0d0d14; }
  form { width: 100%; max-width: 360px; padding: 32px; border-radius: 20px; background: #16161fcc;
    border: 1px solid #ffffff14; backdrop-filter: blur(12px); box-shadow: 0 20px 60px #0008; }
  .lock { width: 48px; height: 48px; border-radius: 14px; display: grid; place-items: center; font-size: 24px;
    background: var(--accent); margin-bottom: 16px; }
  h1 { margin: 0 0 4px; font-size: 22px; }
  p { margin: 0 0 20px; color: #9a9ab0; font-size: 14px; }
  input { width: 100%; padding: 12px 14px; border-radius: 12px; border: 1px solid #ffffff1f; background: #0d0d14;
    color: inherit; font-size: 16px; outline: none; }
  input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 30%, transparent); }
  button { width: 100%; margin-top: 12px; padding: 12px; border: 0; border-radius: 12px; background: var(--accent);
    color: #fff; font-weight: 600; font-size: 16px; cursor: pointer; }
  button:hover { filter: brightness(1.1); }
  .error { color: #ff6b81; font-size: 14px; margin: 10px 0 0; }
</style>
</head>
<body>
<form method="POST" action="${LOGIN_PATH}">
  <div class="lock" aria-hidden="true">🔒</div>
  <h1>${escapeHtml(title)}</h1>
  <p>Enter the password to continue.</p>
  <input type="hidden" name="redirect" value="${escapeHtml(redirect)}">
  <input type="password" name="password" placeholder="Password" autocomplete="current-password" autofocus required aria-label="Password">
  <button type="submit">Unlock</button>
  ${error ? `<p class="error" role="alert">${escapeHtml(error)}</p>` : ""}
</form>
</body>
</html>`;
}

function html(body, status = 200, headers = {}) {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex",
      ...headers,
    },
  });
}

function cookieHeader(value, maxAge, secure) {
  return `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? "; Secure" : ""}`;
}

export async function gate({ request, env, next }) {
  const cfg = config(env);
  if (!cfg.password) {
    return new Response("pages-gate: set the GATE_PASSWORD environment variable.", { status: 500 });
  }

  const url = new URL(request.url);
  const secure = url.protocol === "https:";

  if (cfg.publicPaths.some((p) => url.pathname.startsWith(p))) return next();

  if (url.pathname === LOGOUT_PATH) {
    return new Response(null, { status: 303, headers: { Location: "/", "Set-Cookie": cookieHeader("", 0, secure) } });
  }

  if (url.pathname === LOGIN_PATH && request.method === "POST") {
    const form = await request.formData();
    const redirect = safeRedirect(form.get("redirect"));
    if (await safeEqual(String(form.get("password") || ""), cfg.password, cfg.secret)) {
      const maxAge = Math.round(cfg.hours * 3600);
      const token = await makeToken(cfg.secret, Date.now() + maxAge * 1000);
      return new Response(null, {
        status: 303,
        headers: { Location: redirect, "Set-Cookie": cookieHeader(token, maxAge, secure), "Cache-Control": "no-store" },
      });
    }
    await new Promise((r) => setTimeout(r, FAIL_DELAY_MS));
    return html(loginPage({ ...cfg, redirect, error: "Wrong password. Try again." }), 401);
  }

  if (await verifyToken(cfg.secret, readCookie(request, COOKIE))) {
    const response = await next();
    const out = new Response(response.body, response);
    out.headers.set("Cache-Control", "private, no-store");
    return out;
  }

  return html(loginPage({ ...cfg, redirect: safeRedirect(url.pathname + url.search) }), 401);
}

export const onRequest = gate;
