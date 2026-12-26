import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import worker from "../src/index.js";
import { challenge } from "../src/1017k.js";

const origin = "https://nav.test";
const center = "https://key.test";
const sessionToken = randomBytes(32).toString("base64url");
const code = randomBytes(32).toString("base64url");
const machineToken = randomBytes(32).toString("base64url");
const cookie = "__Host-1017s=" + sessionToken;
const initialLinks = [
  { id: "1", title: "旧链接 A", url: "https://a.example.com", desc: "A", icon: "A", color: "#123456" },
  { id: "2", title: "旧链接 B", url: "https://b.example.com", desc: "B", icon: "B", color: "#654321" },
];

function fixture() {
  const data = new Map([["links", JSON.stringify({ links: initialLinks })]]);
  const user = {
    id: "stable-user-id",
    username: "operator",
    displayName: "管理员",
    avatar: null,
    appId: "acg-nav",
    role: "admin",
    permissions: ["links.manage"],
    sessionExpiresAt: Math.floor(Date.now() / 1000) + 3600,
  };
  let challengeValue;
  let issued = false;
  let revoked = false;
  let state = null;
  const error = (code) => ({ ok: false, error: { code, message: code } });
  const ok = (data) => ({ ok: true, data });
  const env = {
    APP_ID: "acg-nav", APP_ORIGIN: origin, AUTH_ORIGIN: center,
    APP_SECRET: randomBytes(32).toString("base64url"),
    TX_SECRET: randomBytes(32).toString("base64url"),
    NAV_API_TOKEN: machineToken,
    // Stale production configuration must not restore legacy auth.
    ADMIN_USERNAME: "admin", ADMIN_PASSWORD: "old-password",
    NAV: {
      async get(key, options) {
        const value = data.get(key);
        return options?.type === "json" && value ? JSON.parse(value) : value ?? null;
      },
      async put(key, value) { data.set(key, value); },
    },
    AUTH: {
      async verifySession(input) {
        assert.equal(input.clientId, env.APP_ID);
        assert.equal(input.clientSecret, env.APP_SECRET);
        assert.equal(input.version, 1);
        if (state === "offline") throw new Error("service binding offline");
        if (state) return error(state);
        if (revoked || input.sessionToken !== sessionToken) return error("unauthenticated");
        return ok({ user });
      },
      async exchangeCode(input) {
        if (issued || input.code !== code || (await challenge(input.verifier)) !== challengeValue) {
          return error("invalid_grant");
        }
        assert.equal(input.redirectUri, origin + "/auth/callback");
        issued = true;
        revoked = false;
        return ok({ user, sessionToken });
      },
      async getAuthorizedApps() {
        return ok({ apps: [{ id: "acg-nav", name: "鸽子窝", url: origin + "/", icon: null }] });
      },
      async getAvatar() { return ok({ image: null }); },
      async revokeAppSession(input) {
        assert.equal(input.sessionToken, sessionToken);
        revoked = true;
        return ok({ signedOut: true });
      },
      async createLogoutTransaction(input) {
        assert.ok(["global", "all"].includes(input.scope));
        return ok({ continueUrl: center + "/logout?t=" + code });
      },
    },
    ASSETS: {
      async fetch(request) {
        assert.equal(new URL(request.url).pathname, "/assets/1017k-ui.js");
        return new Response(await readFile(new URL("../public/assets/1017k-ui.js", import.meta.url)), {
          headers: { "Content-Type": "application/javascript" },
        });
      },
    },
  };
  const call = (path, init = {}, values = env) => worker.fetch(new Request(origin + path, init), values);
  const links = async () => (await call("/api/links")).json();
  const csrf = async () => (await (await call("/auth/csrf", { headers: { cookie } })).json()).data.csrfToken;
  const write = (method, body, headers = {}, values = env) => call("/api/links", {
    method, headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body),
  }, values);
  return {
    env, user, data, call, links, csrf, write,
    setChallenge(value) { challengeValue = value; },
    setState(value) { state = value; },
  };
}

function assertJsonError(response, status) {
  assert.equal(response.status, status);
  assert.match(response.headers.get("cache-control"), /no-store/);
}

test("public home and existing KV shape survive without auth configuration", async () => {
  const f = fixture();
  const env = { NAV: f.env.NAV, ASSETS: f.env.ASSETS };
  const home = await f.call("/", {}, env);
  assert.equal(home.status, 200);
  const html = await home.text();
  assert.match(html, /旧链接 A/);
  assert.match(html, /<a class="brand" href="\/">.*鸽子窝<\/a>/);
  assert.deepEqual(await (await f.call("/api/links", {}, env)).json(), initialLinks);
  assert.equal((await f.call("/api/links", {}, {})).status, 500);
  assert.equal((await f.call("/", {}, {})).status, 200);
  assert.equal((await f.call("/admin", {}, env)).status, 503);
  assert.equal((await f.call("/auth/me", {}, env)).status, 503);
  assert.equal((await f.write("POST", { title: "blocked" }, {}, env)).status, 503);
  assert.deepEqual(await f.links(), initialLinks);
  const signedOut = await f.call("/signed-out", {}, env);
  assert.equal(signedOut.status, 200);
  assert.match(await signedOut.text(), /已退出登录/);
  const ui = await f.call("/assets/1017k-ui.js", {}, env);
  assert.match(ui.headers.get("content-type"), /javascript/);
  assert.match(await ui.text(), /customElements.define/);
});

test("SDK login and callback preserve the original admin path and validate PKCE", async () => {
  const f = fixture();
  const anonymous = await f.call("/admin");
  assert.equal(anonymous.status, 401);
  assert.match(await anonymous.text(), /key1017-login-button/);
  assert.equal(anonymous.headers.get("www-authenticate"), null);
  const nav = await f.call("/admin/detail?q=1", { headers: { "Sec-Fetch-Mode": "navigate" } });
  assert.equal(nav.status, 303);
  const authorize = new URL(nav.headers.get("location"));
  assert.equal(authorize.origin, center);
  assert.equal(authorize.pathname, "/authorize");
  assert.equal(authorize.searchParams.get("client_id"), "acg-nav");
  assert.equal(authorize.searchParams.get("redirect_uri"), origin + "/auth/callback");
  const txCookie = nav.headers.get("set-cookie").split(";")[0];
  f.setChallenge(authorize.searchParams.get("code_challenge"));
  const callbackPath = "/auth/callback?" + new URLSearchParams({ code, state: authorize.searchParams.get("state") });
  assert.equal((await f.call(callbackPath)).status, 400);
  const result = await f.call(callbackPath, { headers: { cookie: txCookie } });
  assert.equal(result.status, 303);
  assert.equal(result.headers.get("location"), "/admin/detail?q=1");
  const cookies = result.headers.getSetCookie();
  assert.ok(cookies.some((value) => value.includes(cookie) && /HttpOnly/.test(value) && /Secure/.test(value)));
  assert.ok(cookies.some((value) => value.startsWith("__Host-t-") && /Max-Age=0/.test(value)));
  assert.equal((await f.call(callbackPath, { headers: { cookie: txCookie } })).status, 400);
  assert.equal((await f.call("/auth/login?returnTo=https://evil.example")).status, 400);
  assert.equal((await f.call("/auth/unknown")).status, 404);
});

test("admin pages and every write require the application admin role and explicit permission", async () => {
  const f = fixture();
  const admin = await f.call("/admin", { headers: { cookie } });
  assert.equal(admin.status, 200);
  assert.match(admin.headers.get("cache-control"), /no-store/);
  const html = await admin.text();
  assert.match(html, /<a class="brand" href="\/">.*鸽子窝<\/a>/);
  for (const x of ["key1017-account", "btn-save", "btn-del", "btn-add", "drag-handle", "btn-order-save", "/auth/csrf", "X-CSRF-Token"]) {
    assert.ok(html.includes(x), x);
  }
  const current = await (await f.call("/api/me", { headers: { cookie } })).json();
  assert.deepEqual(current, { username: f.user.username });
  const me = await (await f.call("/auth/me", { headers: { cookie } })).json();
  assert.equal(me.data.user.id, f.user.id);
  assert.equal((await f.call("/auth/apps", { headers: { cookie } })).status, 200);
  assert.equal((await f.call("/auth/avatar", { headers: { cookie } })).status, 404);
  assert.equal((await f.call("/auth/account")).headers.get("location"), center + "/account/profile");

  const headers = { cookie, origin, "X-CSRF-Token": await f.csrf() };
  for (const [role, permissions] of [["member", ["links.manage"]], ["admin", []], ["owner", ["links.manage"]], ["admin", ["*"]]]) {
    f.user.role = role;
    f.user.permissions = permissions;
    const denied = await f.call("/admin/nested", { headers: { cookie } });
    assert.equal(denied.status, 403);
    assert.match(await denied.text(), /无管理权限/);
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      assertJsonError(await f.write(method, { id: "1", title: "bad" }, headers), 403);
    }
    assert.equal((await f.call("/api/me", { headers: { cookie } })).status, 403);
  }
  assert.deepEqual(await f.links(), initialLinks);
});

test("browser writes require same-origin CSRF and keep CRUD and ordering behavior", async () => {
  const f = fixture();
  const token = await f.csrf();
  const headers = { cookie, origin, "X-CSRF-Token": token };
  for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
    assert.equal((await f.write(method, {}, {})).status, 401);
    assert.equal((await f.write(method, {}, { cookie, origin })).status, 403);
    assert.equal((await f.write(method, {}, { ...headers, origin: "https://evil.example" })).status, 403);
    assert.equal((await f.write(method, {}, { ...headers, "X-CSRF-Token": machineToken })).status, 403);
  }
  assert.deepEqual(await f.links(), initialLinks);

  const createdResponse = await f.write("POST", { title: "新链接", url: "https://c.example.com", color: "#ff00aa" }, headers);
  assert.equal(createdResponse.status, 201);
  const created = await createdResponse.json();
  assert.ok(created.id);
  assert.equal((await f.write("PUT", { id: "1", title: "保存后的标题", color: "#112233" }, headers)).status, 200);
  assert.equal((await f.write("PUT", { id: "1", color: "invalid" }, headers)).status, 200);
  assert.equal((await f.links())[0].color, "#112233");
  assert.equal((await f.write("PUT", { id: "missing" }, headers)).status, 404);

  const beforeOrder = await f.links();
  const order = beforeOrder.map((link) => link.id).reverse();
  assert.equal((await f.write("PATCH", { order }, headers)).status, 200);
  const reordered = await f.links();
  assert.deepEqual(reordered, [...beforeOrder].reverse());
  const homeHTML = await (await f.call("/")).text();
  assert.ok(homeHTML.indexOf("新链接") < homeHTML.indexOf("保存后的标题"));
  for (const bad of [[order[0]], [order[0], order[0], order[2]], [order[0], "missing", order[2]]]) {
    assert.equal((await f.write("PATCH", { order: bad }, headers)).status, 409);
  }
  assert.equal((await f.write("PATCH", { order: "bad" }, headers)).status, 400);
  assert.deepEqual(await f.links(), reordered);
  assert.equal((await f.write("DELETE", { id: created.id }, headers)).status, 200);
  assert.equal((await f.links()).some((link) => link.id === created.id), false);
  assert.equal((await f.write("POST", null, headers)).status, 400);
  assert.equal((await f.write("POST", {}, { ...headers, "Content-Type": "text/plain" })).status, 400);
});

test("logout, expired sessions, revocation, unavailable center and legacy auth fail closed", async () => {
  const f = fixture();
  const headers = { cookie, origin, "X-CSRF-Token": await f.csrf() };
  assert.equal((await f.call("/auth/logout", { method: "POST", headers: { cookie, origin } })).status, 403);
  for (const scope of ["global", "all"]) {
    const out = await f.call("/auth/logout-" + scope, { method: "POST", headers });
    assert.equal(out.status, 200);
    assert.equal((await out.json()).data.continueUrl, center + "/logout?t=" + code);
  }
  for (const [state, status] of [["unauthenticated", 401], ["forbidden", 403], ["rate_limited", 429], ["offline", 503]]) {
    f.setState(state);
    assert.equal((await f.write("POST", { title: "bad" }, headers)).status, status);
    assert.equal((await f.call("/admin", { headers: { cookie } })).status, status);
    assert.equal((await f.call("/")).status, 200);
  }
  f.setState(null);
  const logout = await f.call("/auth/logout", { method: "POST", headers });
  assert.equal(logout.status, 200);
  assert.match(logout.headers.get("set-cookie"), /__Host-1017s=;.*Max-Age=0/);
  assert.equal((await f.write("DELETE", { id: "1" }, headers)).status, 401);
  assert.equal((await f.call("/auth/me", { headers })).status, 401);
  assert.equal((await f.call("/api/login", { method: "POST", body: JSON.stringify({ username: "admin", password: "old-password" }) })).status, 410);
  assert.equal((await f.call("/api/logout", { method: "POST" })).status, 410);
  assert.equal((await f.write("POST", {}, { cookie: "nav_session=old-token" })).status, 401);
  assert.equal((await f.write("POST", {}, { Authorization: "Basic " + btoa("admin:old-password") })).status, 401);
  assert.equal((await f.write("POST", {}, { Authorization: "Bearer forged" })).status, 401);
  assert.deepEqual(await f.links(), initialLinks);
});

test("independent script key supports all write operations without issuing a user session", async () => {
  const f = fixture();
  const headers = { "X-Nav-Token": machineToken };
  const created = await f.write("POST", { title: "script" }, headers);
  assert.equal(created.status, 201);
  assert.equal(created.headers.get("set-cookie"), null);
  const { id } = await created.json();
  assert.equal((await f.write("PUT", { id, title: "script updated" }, headers)).status, 200);
  assert.equal((await f.write("PATCH", { order: [id, "1", "2"] }, headers)).status, 200);
  assert.equal((await f.write("DELETE", { id }, headers)).status, 200);
  assert.equal((await f.call("/admin", { headers })).status, 401);
  assert.equal((await f.call("/auth/me", { headers })).status, 401);
  assert.equal((await f.write("POST", {}, { "X-Nav-Token": "old-session-token" })).status, 401);
  assert.equal((await f.write("POST", {}, headers, { ...f.env, NAV_API_TOKEN: undefined })).status, 401);
  assert.equal((await f.write("POST", {}, headers, { ...f.env, NAV_API_TOKEN: code })).status, 401);
  assert.equal((await f.write("POST", {}, { ...headers, "X-Nav-Token": code, cookie, origin, "X-CSRF-Token": await f.csrf() })).status, 401);
  assert.equal((await f.write("POST", { title: "service" }, headers, { NAV: f.env.NAV, NAV_API_TOKEN: machineToken })).status, 201);
  const options = await f.call("/api/links", { method: "OPTIONS" });
  assert.match(options.headers.get("Access-Control-Allow-Methods"), /PATCH/);
});
