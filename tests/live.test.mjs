/*
 * Isolated workerd integration test. Uses real Worker service and KV bindings,
 * plus a local AuthService fixture. No live KV or central deployment is contacted.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";

const localPath = (relative) => fileURLToPath(new URL(relative, import.meta.url));
const secret = () => randomBytes(32).toString("base64url");

test("workerd resolves AuthService, KV and the shipped UI asset", async () => {
  const appOrigin = "https://nav.test";
  const authOrigin = "https://key.test";
  const appSecret = secret();
  const session = secret();
  const machineToken = secret();
  const mf = new Miniflare({
    workers: [
      {
        name: "anime-nav",
        scriptPath: localPath("worker-adapter.js"),
        modules: true,
        modulesRules: [{ type: "ESModule", include: ["**/*.js"] }],
        compatibilityDate: "2024-09-23",
        compatibilityFlags: ["nodejs_compat"],
        bindings: {
          APP_ID: "acg-nav",
          APP_ORIGIN: appOrigin,
          AUTH_ORIGIN: authOrigin,
          APP_SECRET: appSecret,
          TX_SECRET: secret(),
          NAV_API_TOKEN: machineToken,
        },
        assets: {
          directory: localPath("../public"),
          binding: "ASSETS",
          routerConfig: { has_user_worker: true, invoke_user_worker_ahead_of_assets: true },
        },
        kvNamespaces: ["NAV"],
        serviceBindings: { AUTH: { name: "1017-key", entrypoint: "AuthService" } },
      },
      {
        name: "1017-key",
        scriptPath: localPath("auth-fixture.js"),
        modules: true,
        modulesRules: [{ type: "ESModule", include: ["**/*.js"] }],
        compatibilityDate: "2024-09-23",
        bindings: { APP_SECRET: appSecret, SESSION_TOKEN: session },
      },
    ],
  });
  try {
    const fetch = (path, init = {}) => mf.dispatchFetch(appOrigin + path, {
      ...init, headers: init.headers,
    });
    const cookie = "__Host-1017s=" + session;
    const authHeaders = { cookie };
    assert.equal((await fetch("/")).status, 200);

    const asset = await fetch("/assets/1017k-ui.js");
    assert.equal(asset.status, 200);
    assert.match(asset.headers.get("content-type"), /javascript/);
    assert.match(await asset.text(), /customElements.define/);

    const anonymous = await fetch("/admin", { headers: { "x-test-fetch-mode": "navigate" }, redirect: "manual" });
    assert.equal(anonymous.status, 303);
    assert.match(anonymous.headers.get("location"), /^https:\/\/key\.test\/authorize\?/);
    const me = await (await fetch("/auth/me", { headers: authHeaders })).json();
    assert.equal(me.data.user.username, "local-admin");
    const admin = await fetch("/admin", { headers: authHeaders });
    assert.equal(admin.status, 200);
    assert.match(await admin.text(), /key1017-account/);
    const csrf = (await (await fetch("/auth/csrf", { headers: authHeaders })).json()).data.csrfToken;

    const post = (headers) => fetch("/api/links", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify({ title: "workerd test", url: "https://example.com", color: "#aabbcc" }),
    });
    assert.equal((await post(authHeaders)).status, 403);
    const created = await post({ ...authHeaders, origin: appOrigin, "X-CSRF-Token": csrf });
    assert.equal(created.status, 201);
    const { id } = await created.json();
    const stored = await (await fetch("/api/links")).json();
    assert.ok(stored.some((link) => link.id === id && link.color === "#aabbcc"));

    const removed = await fetch("/api/links", {
      method: "DELETE",
      headers: { "Content-Type": "application/json", "X-Nav-Token": machineToken },
      body: JSON.stringify({ id }),
    });
    assert.equal(removed.status, 200);
    assert.ok(!(await (await fetch("/api/links")).json()).some((link) => link.id === id));
    assert.equal((await fetch("/api/login", { method: "POST" })).status, 410);
  } finally {
    await mf.dispose();
  }
});
