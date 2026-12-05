import { test } from "node:test";
import assert from "node:assert/strict";
import { gate, makeToken, verifyToken, safeRedirect } from "../functions/_middleware.js";

const env = { GATE_PASSWORD: "hunter2", GATE_PUBLIC: "/robots.txt,/assets/" };
const next = async () => new Response("secret page", { headers: { "Content-Type": "text/html" } });
const call = (path, init = {}, e = env) => gate({ request: new Request("https://site.test" + path, init), env: e, next });
const login = (password, redirect = "/") =>
  call("/__gate/login", { method: "POST", body: new URLSearchParams({ password, redirect }) });
const cookieOf = (res) => res.headers.get("Set-Cookie").split(";")[0];

test("blocks visitors without a session", async () => {
  const res = await call("/members");
  assert.equal(res.status, 401);
  const body = await res.text();
  assert.match(body, /Enter the password/);
  assert.doesNotMatch(body, /secret page/);
});

test("wrong password is rejected and sets no cookie", async () => {
  const res = await login("nope");
  assert.equal(res.status, 401);
  assert.equal(res.headers.get("Set-Cookie"), null);
  assert.match(await res.text(), /Wrong password/);
});

test("right password sets a cookie that unlocks the site", async () => {
  const res = await login("hunter2", "/members?tab=1");
  assert.equal(res.status, 303);
  assert.equal(res.headers.get("Location"), "/members?tab=1");
  const setCookie = res.headers.get("Set-Cookie");
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Secure/);
  assert.match(setCookie, /SameSite=Lax/);

  const page = await call("/members", { headers: { Cookie: cookieOf(res) } });
  assert.equal(page.status, 200);
  assert.equal(await page.text(), "secret page");
  assert.equal(page.headers.get("Cache-Control"), "private, no-store");
});

test("forged, tampered and expired cookies are rejected", async () => {
  const good = await makeToken("hunter2", Date.now() + 60_000);
  const [exp, sig] = good.split(".");
  const cases = [
    `${Number(exp) + 999999}.${sig}`, // extended expiry, old signature
    `${exp}.${sig.slice(0, -1)}x`, // tampered signature
    await makeToken("other-secret", Date.now() + 60_000), // wrong key
    await makeToken("hunter2", Date.now() - 1), // expired
    "garbage",
    "",
  ];
  for (const token of cases) {
    const res = await call("/members", { headers: { Cookie: `__gate=${token}` } });
    assert.equal(res.status, 401, `should reject ${token}`);
  }
  assert.equal(await verifyToken("hunter2", good), true);
});

test("changing the password invalidates old sessions", async () => {
  const res = await login("hunter2");
  const page = await call("/", { headers: { Cookie: cookieOf(res) } }, { GATE_PASSWORD: "new-password" });
  assert.equal(page.status, 401);
});

test("public paths skip the gate", async () => {
  assert.equal((await call("/robots.txt")).status, 200);
  assert.equal((await call("/assets/logo.png")).status, 200);
  assert.equal((await call("/assetsecret")).status, 401);
});

test("redirects never leave the site", () => {
  assert.equal(safeRedirect("/ok?x=1"), "/ok?x=1");
  for (const bad of ["https://evil.test", "//evil.test", "/\\evil.test", "javascript:alert(1)", "", null, "/__gate/login"]) {
    assert.equal(safeRedirect(bad), "/");
  }
});

test("login page escapes the redirect path", async () => {
  const body = await (await call('/"><script>alert(1)</script>')).text();
  assert.doesNotMatch(body, /<script>alert/);
});

test("logout clears the cookie", async () => {
  const res = await call("/__gate/logout");
  assert.equal(res.status, 303);
  assert.match(res.headers.get("Set-Cookie"), /Max-Age=0/);
});

test("fails closed when no password is configured", async () => {
  const res = await call("/", {}, {});
  assert.equal(res.status, 500);
  assert.doesNotMatch(await res.text(), /secret page/);
});
