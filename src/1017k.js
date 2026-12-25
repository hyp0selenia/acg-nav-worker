export const VERSION = 1;
const status = {
  invalid_request: 400,
  invalid_grant: 400,
  unauthenticated: 401,
  forbidden: 403,
  method: 405,
  rate_limited: 429,
  invalid_client: 503,
  unavailable: 503,
  revoke_unknown: 503,
};
export class AuthError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
    this.status = status[code];
  }
}
const check = (v, c = "invalid_request") => {
    if (!v) throw new AuthError(c);
  },
  enc = new TextEncoder(),
  bytes = (s) => enc.encode(s),
  b64 = (b) =>
    btoa(String.fromCharCode(...new Uint8Array(b)))
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replaceAll("=", ""),
  decode = (s) =>
    Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), (c) =>
      c.charCodeAt(0),
    ),
  random = () => b64(crypto.getRandomValues(new Uint8Array(32))),
  now = () => Math.floor(Date.now() / 1000),
  valid = (s) => typeof s === "string" && /^[\w-]{43}$/.test(s),
  S = "__Host-1017s",
  T = "__Host-t-",
  cookie = (n, v = "", age = 0) =>
    n + "=" + v + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + age;
export const challenge = async (v) =>
  b64(await crypto.subtle.digest("SHA-256", bytes(v)));
const word = (x) =>
  typeof x === "string" && x.trim() === x && x.length > 0 && x.length <= 64;
export const hasRole = (u, r) => word(r) && u?.role === r,
  hasPermission = (u, p) =>
    word(p) && Array.isArray(u?.permissions) && u.permissions.includes(p),
  hasAnyPermission = (u, a) =>
    Array.isArray(a) &&
    a.length > 0 &&
    a.every(word) &&
    a.some((p) => hasPermission(u, p)),
  hasAllPermissions = (u, a) =>
    Array.isArray(a) && a.length > 0 && a.every((p) => hasPermission(u, p));
const headers = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
  },
  json = (data) => Response.json({ ok: true, data }, { headers }),
  redirect = (location) =>
    new Response(null, { status: 303, headers: { ...headers, location } });
function errorResponse(e) {
  if (!(e instanceof AuthError)) e = new AuthError("unavailable");
  const r = Response.json(
    {
      ok: false,
      error: {
        code: e.code,
        message:
          e.code === "revoke_unknown"
            ? "本地已退出，远程撤销未确认"
            : "认证请求未完成",
      },
    },
    { status: e.status, headers },
  );
  if (e.status === 401 || e.code === "revoke_unknown")
    r.headers.append("Set-Cookie", cookie(S));
  return r;
}
function path(p) {
  check(typeof p === "string" && bytes(p).length <= 512 && !p.includes("#"));
  let v = p;
  for (let i = 0; i < 5; i++) {
    check(
      /^\/(?!\/)/.test(v) &&
        !/[\\\x00-\x1f\x7f]/.test(v) &&
        !/^\/auth(?:\/|$)/i.test(new URL(v, "https://safe.test").pathname),
    );
    check(!new URL(v, "https://safe.test").pathname.startsWith("//"));
    if (!/%[\da-f]{2}/i.test(v)) {
      const normalized = new URL(p, "https://safe.test");
      return normalized.pathname + normalized.search;
    }
    try {
      v = decodeURIComponent(v);
    } catch {
      check(false);
    }
  }
  check(false);
}
/** 创建单应用认证客户端。仅接受可信部署配置，不能从请求覆盖。 */
export function create1017Key(env, options = {}) {
  const cfg = (k) => (Object.hasOwn(options, k) ? options[k] : env[k]),
    auth = cfg("AUTH"),
    clientId = cfg("APP_ID"),
    clientSecret = cfg("APP_SECRET"),
    tx = cfg("TX_SECRET"),
    origin = cfg("APP_ORIGIN"),
    center = cfg("AUTH_ORIGIN"),
    redirectUri = origin + "/auth/callback",
    cache = new WeakMap();
  check(
    auth &&
      typeof clientId === "string" &&
      /^[a-z][a-z0-9-]{0,31}$/.test(clientId) &&
      valid(clientSecret) &&
      valid(tx) &&
      tx !== clientSecret &&
      origin !== center &&
      [origin, center].every(
        (x) =>
          URL.canParse(x) &&
          x.startsWith("https://") &&
          new URL(x).origin === x,
      ),
    "invalid_client",
  );
  function read(r) {
    const u = new URL(r.url),
      cookies = new Map();
    check(
      u.origin === origin &&
        (!r.headers.has("host") || r.headers.get("host") === u.host),
    );
    for (const c of (r.headers.get("cookie") || "").split(";")) {
      let [k, ...a] = c.trim().split("=");
      if (k === S || k.startsWith(T)) {
        check(!cookies.has(k));
        cookies.set(k, a.join("="));
      }
    }
    return { u, cookies, s: cookies.get(S) };
  }
  const key = (alg) =>
    crypto.subtle.importKey(
      "raw",
      decode(tx),
      alg,
      false,
      alg === "AES-GCM" ? ["encrypt", "decrypt"] : ["sign", "verify"],
    );
  async function rpc(method, input) {
    let timer;
    try {
      const res = await Promise.race([
        auth[method]({ version: 1, clientId, clientSecret, ...input }),
        new Promise((_, reject) => {
          timer = setTimeout(reject, options.timeoutMs ?? 3000);
        }),
      ]);
      if (
        res?.ok === false &&
        Object.hasOwn(status, res.error?.code) &&
        typeof res.error.message === "string"
      )
        throw new AuthError(res.error.code);
      const d = res?.data,
        u = d?.user,
        txt = (x) => typeof x === "string" && x.length > 0 && x.length <= 128,
        img = (x) => x === null || (txt(x) && x.startsWith("https://"));
      check(
        res?.ok === true &&
          d &&
          {
            exchangeCode: () => valid(d.sessionToken) && userOK(),
            verifySession: userOK,
            getAvatar: () =>
              d.image === null ||
              (["image/png", "image/jpeg", "image/webp"].includes(
                d.image?.type,
              ) &&
                d.image.bytes instanceof ArrayBuffer &&
                d.image.bytes.byteLength > 0 &&
                d.image.bytes.byteLength <= 2 * 1024 * 1024),
            getAuthorizedApps: () =>
              Array.isArray(d.apps) &&
              d.apps.every(
                (a) =>
                  txt(a.id) &&
                  txt(a.name) &&
                  img(a.icon) &&
                  new URL(a.url).origin + "/" === a.url &&
                  a.url.startsWith("https://"),
              ),
            revokeAppSession: () => d.signedOut === true,
            createLogoutTransaction: () =>
              d.continueUrl.startsWith(center + "/logout?t=") &&
              valid(d.continueUrl.slice((center + "/logout?t=").length)),
          }[method](),
        "unavailable",
      );
      function userOK() {
        return (
          u?.appId === clientId &&
          [u.id, u.username, u.displayName].every(txt) &&
          (u.avatar === null ||
            (typeof u.avatar === "string" &&
              u.avatar.length <= 2048 &&
              u.avatar.startsWith("https://") &&
              URL.canParse(u.avatar))) &&
          word(u.role) &&
          Array.isArray(u.permissions) &&
          u.permissions.length <= 64 &&
          u.permissions.every(word) &&
          Number.isSafeInteger(u.sessionExpiresAt) &&
          u.sessionExpiresAt > now()
        );
      }
      if (method === "verifySession" || method === "exchangeCode") {
        const {
          id,
          username,
          displayName,
          avatar,
          appId,
          role,
          permissions,
          sessionExpiresAt,
        } = u;
        return {
          user: {
            id,
            username,
            displayName,
            avatar,
            appId,
            role,
            permissions,
            sessionExpiresAt,
          },
          ...(method === "exchangeCode"
            ? { sessionToken: d.sessionToken }
            : {}),
        };
      }
      if (method === "getAuthorizedApps")
        return {
          apps: d.apps.map(({ id, name, url, icon }) => ({
            id,
            name,
            url,
            icon,
          })),
        };
      if (method === "getAvatar") return { image: d.image };
      return method === "createLogoutTransaction"
        ? { continueUrl: d.continueUrl }
        : { signedOut: true };
    } catch (e) {
      throw e instanceof AuthError ? e : new AuthError("unavailable");
    } finally {
      clearTimeout(timer);
    }
  }
  /** 同一个 Request 共享验证，失效时返回 null。 */
  async function getSession(r) {
    const { s } = read(r);
    if (!valid(s)) return null;
    if (!cache.has(r))
      cache.set(
        r,
        rpc("verifySession", { sessionToken: s }).catch((e) => {
          if (e.status === 401) return null;
          throw e;
        }),
      );
    return cache.get(r);
  }
  const getUser = async (r) => (await getSession(r))?.user ?? null;
  async function session(r) {
    check(await getUser(r), "unauthenticated");
    return read(r).s;
  }
  /** 仅返回中心授权的应用列表。 */ async function getApps(r) {
    return (await rpc("getAuthorizedApps", { sessionToken: await session(r) }))
      .apps;
  }
  /** 构造固定中心白名单地址。 */ function getAccountUrl(section = "profile") {
    check(["profile", "security", "devices", "apps"].includes(section));
    return (
      center +
      "/account/" +
      (section === "devices" ? "security#devices" : section)
    );
  }
  /** 生成一次性 PKCE 事务。 */
  async function login(r, returnTo) {
    const { u, cookies } = read(r);
    check(r.method === "GET", "method");
    check(u.searchParams.getAll("returnTo").length <= 1);
    check(
      [...cookies.keys()].filter((k) => k.startsWith(T)).length < 4,
      "rate_limited",
    );
    const state = random(),
      verifier = random(),
      iv = crypto.getRandomValues(new Uint8Array(12)),
      data = {
        state,
        verifier,
        p: path(returnTo ?? u.searchParams.get("returnTo") ?? "/"),
        exp: now() + 300,
      };
    const cipher = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: bytes(clientId + origin) },
      await key("AES-GCM"),
      bytes(JSON.stringify(data)),
    );
    const out = redirect(
      center +
        "/authorize?" +
        new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: "code",
          state,
          code_challenge: await challenge(verifier),
          code_challenge_method: "S256",
        }),
    );
    out.headers.append(
      "Set-Cookie",
      cookie(T + state, b64(iv) + "." + b64(cipher), 300),
    );
    return out;
  }
  /** 严格校验回调，成功和失败均销毁对应事务。 */
  async function callback(r) {
    const { u, cookies } = read(r),
      q = u.searchParams,
      state = q.get("state");
    check(r.method === "GET", "method");
    check(
      valid(state) && q.getAll("state").length === 1 && cookies.has(T + state),
    );
    let out;
    try {
      check(q.size === 2);
      let d;
      try {
        const [iv, c, ...extra] = cookies.get(T + state).split(".");
        check(!extra.length && b64(decode(c)) === c && b64(decode(iv)) === iv);
        d = JSON.parse(
          new TextDecoder().decode(
            await crypto.subtle.decrypt(
              {
                name: "AES-GCM",
                iv: decode(iv),
                additionalData: bytes(clientId + origin),
              },
              await key("AES-GCM"),
              decode(c),
            ),
          ),
        );
      } catch {
        check(false);
      }
      check(d.state === state && d.exp > now());
      path(d.p);
      if (q.has("error"))
        check(
          false,
          q.get("error") === "access_denied"
            ? "forbidden"
            : q.get("error") === "login_required"
              ? "unauthenticated"
              : "invalid_request",
        );
      check(valid(q.get("code")));
      const a = await rpc("exchangeCode", {
        redirectUri,
        code: q.get("code"),
        verifier: d.verifier,
      });
      out = redirect(d.p);
      out.headers.append(
        "Set-Cookie",
        cookie(
          S,
          a.sessionToken,
          Math.min(604800, a.user.sessionExpiresAt - now()),
        ),
      );
    } catch (e) {
      out = errorResponse(e);
    }
    out.headers.append("Set-Cookie", cookie(T + state));
    return out;
  }
  /** 不消费正文，仅认证 Origin 与令牌。 */
  async function getCsrfToken(r) {
    return csrfFor(await session(r));
  }
  async function csrfFor(s) {
    return b64(
      await crypto.subtle.sign(
        "HMAC",
        await key({ name: "HMAC", hash: "SHA-256" }),
        bytes(clientId + s),
      ),
    );
  }
  async function verifyCsrf(r) {
    const v = r.headers.get("x-csrf-token");
    return (
      r.headers.get("origin") === origin &&
      valid(v) &&
      v === (await getCsrfToken(r))
    );
  }
  /** 本地撤销或创建一次性中心确认事务。 */ async function signout(r, scope) {
    check(r.method === "POST", "method");
    const sessionToken = read(r).s;
    check(valid(sessionToken), "unauthenticated");
    check(
      r.headers.get("origin") === origin &&
        r.headers.get("x-csrf-token") === (await csrfFor(sessionToken)),
      "forbidden",
    );
    if (scope)
      return json(
        await rpc("createLogoutTransaction", { scope, sessionToken }),
      );
    try {
      const out = json(await rpc("revokeAppSession", { sessionToken }));
      out.headers.append("Set-Cookie", cookie(S));
      cache.delete(r);
      return out;
    } catch (e) {
      return errorResponse(
        e.status === 401 || e.status === 403
          ? e
          : new AuthError("revoke_unknown"),
      );
    }
  }
  const logout = (r) => signout(r),
    logoutGlobal = (r) => signout(r, "global"),
    logoutAll = (r) => signout(r, "all");
  /** 返回判别联合。page 只对 GET 导航自动登录。 */ async function requireUser(
    r,
    o = {},
  ) {
    try {
      const user = await getUser(r),
        { u, s } = read(r);
      if (
        !user &&
        o.mode === "page" &&
        r.method === "GET" &&
        r.headers.get("sec-fetch-mode") === "navigate"
      ) {
        const response = await login(r, u.pathname + u.search);
        if (s) response.headers.append("Set-Cookie", cookie(S));
        return { ok: false, user: null, response };
      }
      check(user, "unauthenticated");
      check(
        (!("role" in o) || hasRole(user, o.role)) &&
          (!("permission" in o) || hasPermission(user, o.permission)),
        "forbidden",
      );
      return { ok: true, user, response: null };
    } catch (e) {
      return { ok: false, user: null, response: errorResponse(e) };
    }
  }
  /** 业务异常交由调用方处理。 */
  async function protect(r, handler, o) {
    const a = await requireUser(r, o);
    return a.ok ? handler(a.user, r) : a.response;
  }
  /** 必须在业务路由之前调用。 */
  async function handle(r) {
    try {
      const { u } = read(r),
        q = u.searchParams,
        n = u.pathname.slice(6);
      if (!u.pathname.startsWith("/auth/")) return null;
      const routes = {
        login,
        callback,
        account: () => {
          check(q.size === 0 || (q.size === 1 && q.has("section")));
          return redirect(getAccountUrl(q.get("section") ?? undefined));
        },
        me: async () => {
          await session(r);
          return json({ user: await getUser(r) });
        },
        avatar: async () => {
          const { s } = read(r);
          check(valid(s), "unauthenticated");
          const { image } = await rpc("getAvatar", { sessionToken: s });
          if (!image) return new Response(null, { status: 404, headers });
          return new Response(image.bytes, {
            headers: {
              ...headers,
              "Content-Type": image.type,
              "X-Content-Type-Options": "nosniff",
            },
          });
        },
        apps: async () => json({ apps: await getApps(r) }),
        csrf: async () => json({ csrfToken: await getCsrfToken(r) }),
        logout,
        "logout-global": logoutGlobal,
        "logout-all": logoutAll,
      };
      if (!Object.hasOwn(routes, n)) return null;
      check(r.method === (n.startsWith("logout") ? "POST" : "GET"), "method");
      return await routes[n](r);
    } catch (e) {
      return errorResponse(e);
    }
  }
  return {
    handle,
    getSession,
    getUser,
    getApps,
    getAccountUrl,
    isAuthenticated: async (r) => !!(await getUser(r)),
    requireUser,
    requireRole: (r, role, o) => requireUser(r, { ...o, role }),
    requirePermission: (r, permission, o) =>
      requireUser(r, { ...o, permission }),
    protect,
    login,
    callback,
    logout,
    logoutGlobal,
    logoutAll,
    getCsrfToken,
    verifyCsrf,
    errorResponse,
    hasRole,
    hasPermission,
    hasAnyPermission,
    hasAllPermissions,
  };
}
