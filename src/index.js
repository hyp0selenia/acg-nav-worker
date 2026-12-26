import { AuthError, create1017Key } from "./1017k.js";

const ADMIN_ACCESS = { role: "admin", permission: "links.manage" };

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;

    // 认证路由优先交给 SDK，避免落入首页。
    if (path === "/auth" || path.startsWith("/auth/")) {
      let response;
      try {
        const key = create1017Key(env);
        response = (await key.handle(request)) || jsonResponse({ error: "Not found" }, 404);
      } catch (error) {
        response = authErrorResponse(error);
      }
      // 浏览器登录/回调错误以应用页面提示，API 保留 SDK 的 JSON 协议。
      if (response.status >= 400 &&
          request.headers.get("Sec-Fetch-Mode") === "navigate" &&
          ["/auth/login", "/auth/callback"].includes(path)) {
        return adminAuthFailure(response, request, "/admin");
      }
      return response;
    }

    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, X-Nav-Token, X-CSRF-Token",
          "Access-Control-Max-Age": "86400",
          "Cache-Control": "no-store",
        },
      });
    }

    if (path === "/admin" || path.startsWith("/admin/")) {
      return handleAdmin(request, env);
    }

    if (path === "/signed-out") {
      return noStoreHtml(authPage("已退出登录", "已退出鸽子窝管理后台。", true));
    }

    // 旧的人类认证入口已停用，脚本应使用独立的 X-Nav-Token。
    if (path === "/api/login" || path === "/api/logout") {
      return jsonResponse({ error: "请使用 1017K 统一通行证" }, 410);
    }

    if (path === "/api/me") {
      return handleMe(request, env);
    }

    if (path === "/api/links") {
      return handleApiLinks(request, env);
    }

    // 只有公开的 UI 模块通过静态资源绑定提供服务。
    if (path === "/assets/1017k-ui.js") {
      return env.ASSETS ? env.ASSETS.fetch(request) : new Response(null, { status: 404 });
    }

    return handleHome(request, env);
  },
};

/* ==================== 配置检查 ==================== */

// KV 未绑定时给出明确提示，而不是抛异常变成 500
function kv(env) {
  const ns = env && env.NAV;
  if (!ns || typeof ns.get !== "function" || typeof ns.put !== "function") return null;
  return ns;
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
      "Cache-Control": "no-store",
    },
  });
}

function kvMissingResponse() {
  return jsonResponse(
    {
      error: "KV 未绑定",
      hint: "请在 Cloudflare Dashboard → 该 Worker → Settings → 变量和绑定 中添加 KV 命名空间绑定，变量名必须是 NAV。",
    },
    500
  );
}

/* ==================== 通行证及脚本鉴权 ==================== */

function authErrorResponse(error) {
  const code = error instanceof AuthError ? error.code : "unavailable";
  return jsonResponse({ ok: false, error: { code, message: "认证请求未完成" } },
    error instanceof AuthError ? error.status : 503);
}

function noStoreHtml(body, status = 200, sourceHeaders) {
  const headers = new Headers(sourceHeaders);
  headers.delete("Content-Length");
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set("Cache-Control", "no-store, no-cache, must-revalidate");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Pragma", "no-cache");
  return new Response(body, { status, headers });
}

async function handleMe(request, env) {
  if (request.method !== "GET") return jsonResponse({ error: "Method not allowed" }, 405);
  try {
    const key = create1017Key(env);
    const guard = await key.requireUser(request, ADMIN_ACCESS);
    if (!guard.ok) return guard.response;
    return jsonResponse({ username: guard.user.username });
  } catch (error) {
    return authErrorResponse(error);
  }
}

// 独立的机器密钥只用于写入链接 API。不签发会话，不接受旧 Cookie 或密码。
async function validApiToken(request, env) {
  const token = request.headers.get("X-Nav-Token");
  const expected = env.NAV_API_TOKEN;
  if (!/^[A-Za-z0-9_-]{43}$/.test(expected || "") ||
      !/^[A-Za-z0-9_-]{43}$/.test(token || "")) return false;
  const encoder = new TextEncoder();
  const [a, b] = await Promise.all([token, expected].map(async (value) =>
    new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)))
  ));
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function authorizeWrite(request, env) {
  // 显式机器凭据不依赖用户会话，且错误密钥不能回退为浏览器会话。
  if (request.headers.has("X-Nav-Token")) {
    return (await validApiToken(request, env))
      ? null
      : jsonResponse({ error: "API 密钥无效" }, 401);
  }
  try {
    const key = create1017Key(env);
    const guard = await key.requireUser(request, ADMIN_ACCESS);
    if (!guard.ok) return guard.response;
    if (!(await key.verifyCsrf(request))) {
      return key.errorResponse(new AuthError("forbidden"));
    }
    return null;
  } catch (error) {
    return authErrorResponse(error);
  }
}

/* ==================== 工具函数 ==================== */

async function getLinks(env) {
  const ns = kv(env);
  if (!ns) return null;

  const data = await ns.get("links", { type: "json" });
  if (Array.isArray(data)) return data;

  // 兼容 { links: [...] } 这种包装写法，避免误判成「配置丢了」
  if (data && Array.isArray(data.links)) return data.links;

  // 默认链接（首次运行自动写入）
  const defaultLinks = [
    {
      id: crypto.randomUUID(),
      title: "🕊️ 鸽子窝",
      url: "https://github.com/hyp0selenia/acg-nav-worker",
      desc: "咕咕咕",
      icon: "🕊️",
      color: "#000000",
    },
    {
      id: crypto.randomUUID(),
      title: "这是测试",
      url: "https://github.com/hyp0selenia/acg-nav-worker",
      desc: "这是描述",
      icon: "🔗",
      color: "#a78bfa",
    },
  ];
  await ns.put("links", JSON.stringify(defaultLinks));
  return defaultLinks;
}

async function saveLinks(env, links) {
  const ns = kv(env);
  if (!ns) return false;
  await ns.put("links", JSON.stringify(links));
  return true;
}

// <input type="color"> 只接受 #rrggbb，非法值会让保存时静默改色
function normalizeColor(value, fallback = "#a78bfa") {
  if (/^#[0-9a-fA-F]{6}$/.test(String(value || ""))) return String(value);
  // 传入的兜底值也可能是历史脏数据，兜不住就退回默认色
  if (/^#[0-9a-fA-F]{6}$/.test(String(fallback || ""))) return String(fallback);
  return "#a78bfa";
}

function str(value, fallback = "") {
  return typeof value === "string" ? value : fallback;
}

/* ==================== API ==================== */

async function handleApiLinks(request, env) {
  if (!kv(env)) return kvMissingResponse();

  // 公开读取
  if (request.method === "GET") {
    const links = await getLinks(env);
    return jsonResponse(links || []);
  }

  if (!["POST", "PUT", "PATCH", "DELETE"].includes(request.method)) {
    return jsonResponse({ error: "Method not allowed" }, 405);
  }

  // 人类写入必须验证应用角色、权限及同源 CSRF，机器写入验证独立密钥。
  const denied = await authorizeWrite(request, env);
  if (denied) return denied;

  if (request.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase() !== "application/json") {
    return jsonResponse({ error: "请求格式错误" }, 400);
  }

  if (request.method === "POST") {
    let body;
    try {
      body = await request.json();
    } catch (err) {
      return jsonResponse({ error: "请求格式错误" }, 400);
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return jsonResponse({ error: "请求格式错误" }, 400);
    }

    const links = await getLinks(env);
    const newLink = {
      id: crypto.randomUUID(),
      title: str(body.title) || "未命名",
      url: str(body.url) || "#",
      desc: str(body.desc),
      icon: str(body.icon) || "🔗",
      color: normalizeColor(body.color),
    };
    links.push(newLink);
    await saveLinks(env, links);
    return jsonResponse(newLink, 201);
  }

  // 排序：只接收「id 顺序」数组，不重新上传链接内容
  if (request.method === "PATCH") {
    let body;
    try {
      body = await request.json();
    } catch (err) {
      return jsonResponse({ error: "请求格式错误" }, 400);
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return jsonResponse({ error: "请求格式错误" }, 400);
    }

    const order = body && body.order;
    if (!Array.isArray(order)) {
      return jsonResponse({ error: "order 必须是 id 数组" }, 400);
    }

    const links = await getLinks(env);
    const byId = new Map(links.map((l) => [l.id, l]));

    // 必须与现有链接一一对应，否则宁可拒绝也不要把链接搞丢
    if (order.length !== links.length || new Set(order).size !== order.length) {
      return jsonResponse({ error: "排序数据与当前链接不一致，请刷新页面后重试" }, 409);
    }
    const reordered = [];
    for (const id of order) {
      const l = byId.get(id);
      if (!l) {
        return jsonResponse({ error: "排序数据与当前链接不一致，请刷新页面后重试" }, 409);
      }
      reordered.push(l);
    }

    await saveLinks(env, reordered);
    return jsonResponse({ success: true, order: order });
  }

  if (request.method === "PUT") {
    let body;
    try {
      body = await request.json();
    } catch (err) {
      return jsonResponse({ error: "请求格式错误" }, 400);
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return jsonResponse({ error: "请求格式错误" }, 400);
    }

    const links = await getLinks(env);
    const idx = links.findIndex((l) => l.id === body.id);
    if (idx === -1) return jsonResponse({ error: "链接不存在（可能已被删除）" }, 404);

    const patch = { ...body };
    delete patch.id;
    if (patch.color !== undefined) patch.color = normalizeColor(patch.color, links[idx].color);
    links[idx] = { ...links[idx], ...patch };
    await saveLinks(env, links);
    return jsonResponse(links[idx]);
  }

  if (request.method === "DELETE") {
    let body;
    try {
      body = await request.json();
    } catch (err) {
      return jsonResponse({ error: "请求格式错误" }, 400);
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return jsonResponse({ error: "请求格式错误" }, 400);
    }

    let links = await getLinks(env);
    links = links.filter((l) => l.id !== body.id);
    await saveLinks(env, links);
    return jsonResponse({ success: true });
  }

  return jsonResponse({ error: "Method not allowed" }, 405);
}

/* ==================== 站点与样式 ==================== */

const SITE_NAME = "鸽子窝";

// 站点图标：直接用鸽子 emoji，不额外占一个静态文件。
//
// 两个容易踩的点，别删：
// 1) 必须保留 emoji 后面的变体选择符 U+FE0F。少了它浏览器会渲染成黑白线稿
//    （实测对比过：带 VS16 是彩色鸽子，不带是纯黑轮廓）。
// 2) 用 SVG 内嵌 emoji 文本，而不是把 emoji 直接塞进 data URI 裸文本里 ——
//    后者在部分浏览器会因为编码问题画不出来。
const FAVICON =
  "data:image/svg+xml," +
  encodeURIComponent(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">` +
      `<text x="50" y="52" font-size="84" text-anchor="middle" dominant-baseline="central">🕊️</text>` +
      `</svg>`
  );

const FAVICON_LINK = `<link rel="icon" href="${FAVICON}">`;

// 全站共用的样式。手写 CSS + 设计变量，不引外部 UI 库也不拉远程字体。
// 全站共用的样式。手写 CSS + 设计变量，不引外部 UI 库也不拉远程字体。
// 配色走暖色 ACG 风：粉紫渐变 + 柔和圆角，但不堆砌动效。
const APP_CSS = `
:root {
  color-scheme: light;
  --bg1: #fff5f9;
  --bg2: #f6f0ff;
  --bg3: #eef3ff;
  --surface: rgba(255, 255, 255, .86);
  --surface-solid: #ffffff;
  --surface-2: #fbf2f9;
  --border: #f0dcec;
  --border-strong: #e3c4dd;
  --text: #46344c;
  --muted: #8b7893;
  --faint: #b3a2b9;
  --ink: #ec4899;
  --ink2: #8b5cf6;
  --accent: #a855f7;
  --accent-soft: #f6ecff;
  --danger: #c0392b;
  --danger-soft: #fdf1f0;
  --ok: #0f7a4d;
  --radius: 11px;
  --radius-lg: 18px;
  --shadow-sm: 0 1px 2px rgba(167, 139, 250, .10);
  --shadow: 0 2px 6px rgba(167, 139, 250, .10), 0 16px 32px -18px rgba(167, 139, 250, .45);
  --font: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", Roboto, Helvetica, Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0;
  min-height: 100vh;
  background: linear-gradient(158deg, var(--bg1) 0%, var(--bg2) 52%, var(--bg3) 100%);
  background-attachment: fixed;
  color: var(--text);
  font-family: var(--font);
  font-size: 15px;
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}
a { color: inherit; }
h1, h2, h3 { margin: 0; font-weight: 700; letter-spacing: -.01em; line-height: 1.25; }
p { margin: 0; }
input, button, textarea { font: inherit; color: inherit; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 8px; }

.shell { position: relative; max-width: 900px; margin: 0 auto; padding: 0 24px 56px; }
main { padding-top: 30px; }

/* 顶栏 */
.topbar {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  height: 60px; border-bottom: 1px solid var(--border);
}
.brand { display: inline-flex; align-items: center; gap: 9px; font-size: 14px; font-weight: 700; text-decoration: none; }
.brand:hover { color: var(--ink2); }
.brand-dot {
  width: 9px; height: 9px; border-radius: 50%;
  background: linear-gradient(135deg, var(--ink), var(--ink2));
  box-shadow: 0 0 0 3px rgba(236, 72, 153, .12);
}
.topbar-link, .topbar-user {
  font-size: 13px; color: var(--muted); text-decoration: none;
  padding: 5px 11px; border-radius: 999px; border: 1px solid transparent;
}
.topbar-link:hover { color: var(--text); background: rgba(255, 255, 255, .75); }
.topbar-user {
  display: inline-flex; align-items: center; gap: 7px;
  border-color: var(--border); background: var(--surface);
}
.topbar-user b { color: var(--text); font-weight: 700; }
.topbar-actions { display: flex; align-items: center; gap: 8px; }

/* 排版 */
.eyebrow {
  display: inline-block;
  font-size: 11.5px; font-weight: 700; letter-spacing: .1em; text-transform: uppercase;
  color: var(--ink);
  background: rgba(255, 255, 255, .7);
  border: 1px solid var(--border);
  border-radius: 999px; padding: 3px 11px; margin-bottom: 12px;
}
.display {
  font-size: clamp(26px, 3.4vw, 33px);
  background: linear-gradient(92deg, var(--ink) 0%, var(--ink2) 100%);
  -webkit-background-clip: text; background-clip: text;
  -webkit-text-fill-color: transparent; color: transparent;
  /* 兜底：不支持 background-clip:text 的浏览器仍然看得见文字 */
  display: inline-block;
}
.lede { color: var(--muted); margin-top: 8px; max-width: 48ch; font-size: 14.5px; }

/* 头像与浮动装饰 */
.hero { display: flex; align-items: center; gap: 16px; }
.avatar {
  flex: none; width: 62px; height: 62px; border-radius: 50%;
  display: grid; place-items: center; font-size: 30px; line-height: 1;
  background: linear-gradient(135deg, #fbcfe8, #ddd6fe);
  border: 3px solid #fff;
  box-shadow: 0 10px 24px -12px rgba(167, 139, 250, .8);
  animation: bob 2.8s ease-in-out infinite;
}
@keyframes bob {
  0%, 100% { transform: translateY(0); }
  50% { transform: translateY(-6px); }
}
.bg-deco { position: fixed; inset: 0; z-index: -1; overflow: hidden; pointer-events: none; }
.bg-deco span {
  position: absolute; font-size: 2.3rem; opacity: .12;
  animation: float 20s ease-in-out infinite;
}
.bg-deco span:nth-child(1) { top: 10%; left: 5%; animation-delay: 0s; }
.bg-deco span:nth-child(2) { top: 28%; right: 8%; animation-delay: 4s; }
.bg-deco span:nth-child(3) { bottom: 22%; left: 12%; animation-delay: 8s; }
.bg-deco span:nth-child(4) { bottom: 10%; right: 10%; animation-delay: 12s; }
.bg-deco span:nth-child(5) { top: 52%; left: 46%; animation-delay: 16s; }
@keyframes float {
  0%, 100% { transform: translateY(0) rotate(0deg); }
  50% { transform: translateY(-22px) rotate(7deg); }
}
@media (prefers-reduced-motion: reduce) {
  .avatar, .bg-deco span { animation: none; }
  * { transition: none !important; }
}

/* 卡片网格 */
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(272px, 1fr)); gap: 14px; margin-top: 26px; }
.card {
  position: relative; overflow: hidden;
  display: flex; align-items: center; gap: 12px;
  padding: 14px 15px;
  background: var(--surface); border: 1px solid rgba(255, 255, 255, .8);
  border-radius: var(--radius-lg);
  text-decoration: none;
  box-shadow: var(--shadow-sm);
  backdrop-filter: blur(10px);
  transition: transform .22s cubic-bezier(.34, 1.4, .64, 1), box-shadow .22s ease, border-color .22s ease;
}
.card::before {
  content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 4px;
  background: var(--accent);
}
.card:hover {
  transform: translateY(-4px);
  box-shadow: var(--shadow);
  border-color: #fff;
}
.card:active { transform: translateY(-1px); }
.card-icon {
  flex: none; width: 40px; height: 40px; border-radius: 13px;
  display: grid; place-items: center; font-size: 20px; line-height: 1;
  background: color-mix(in srgb, var(--accent) 14%, #fff);
  box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--accent) 24%, transparent);
}
.card-body { min-width: 0; flex: 1; display: flex; flex-direction: column; }
.card-title {
  font-size: 14.5px; font-weight: 700; white-space: nowrap;
  overflow: hidden; text-overflow: ellipsis;
}
.card-meta {
  font-size: 12.5px; color: var(--muted); white-space: nowrap;
  overflow: hidden; text-overflow: ellipsis;
}
.card-arrow { flex: none; width: 17px; height: 17px; color: var(--accent); opacity: .45; transition: transform .2s ease, opacity .2s ease; }
.card:hover .card-arrow { opacity: 1; transform: translateX(3px); }

/* 空状态 */
.empty {
  grid-column: 1 / -1; text-align: center; padding: 44px 24px;
  border: 1.5px dashed var(--border-strong); border-radius: var(--radius-lg);
  background: rgba(255, 255, 255, .6);
}
.empty-title { font-weight: 700; font-size: 14.5px; }
.empty-desc { color: var(--muted); font-size: 13px; margin-top: 3px; }
.empty-desc a { color: var(--ink); }

/* 页脚 */
.footer {
  display: flex; align-items: center; gap: 9px;
  margin-top: 52px; padding-top: 18px; border-top: 1px solid var(--border);
  font-size: 12.5px; color: var(--faint);
}
.footer-sep { width: 3px; height: 3px; border-radius: 50%; background: var(--border-strong); }

/* 表单 */
.field { display: flex; flex-direction: column; gap: 5px; min-width: 0; }
.field label { font-size: 12px; font-weight: 600; color: var(--muted); }
.input {
  width: 100%; padding: 8px 11px; background: var(--surface-solid);
  border: 1px solid var(--border-strong); border-radius: var(--radius);
  font-size: 14px; transition: border-color .15s ease, box-shadow .15s ease;
}
.input::placeholder { color: var(--faint); }
.input:hover { border-color: var(--faint); }
.input:focus { outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px rgba(168, 85, 247, .15); }

/* 按钮 */
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 6px;
  padding: 8px 14px; border-radius: 999px; border: 1px solid transparent;
  font-size: 13.5px; font-weight: 600; cursor: pointer; text-decoration: none;
  white-space: nowrap;
  transition: background .15s ease, border-color .15s ease, color .15s ease, opacity .15s ease, transform .15s ease;
}
.btn:disabled { opacity: .5; cursor: not-allowed; }
.btn-primary { background: linear-gradient(92deg, var(--ink), var(--ink2)); color: #fff; box-shadow: 0 8px 18px -10px rgba(167, 139, 250, .9); }
.btn-primary:hover:not(:disabled) { transform: translateY(-1px); }
.btn-ghost { background: rgba(255, 255, 255, .86); border-color: var(--border-strong); color: var(--muted); }
.btn-ghost:hover:not(:disabled) { color: var(--ink); border-color: var(--ink); background: #fff; }
.btn-quiet { background: transparent; color: var(--muted); padding: 6px 10px; font-size: 13px; }
.btn-quiet:hover:not(:disabled) { background: rgba(168, 85, 247, .10); color: var(--ink2); }
.btn-danger { background: transparent; color: var(--faint); padding: 6px 10px; font-size: 13px; }
.btn-danger:hover:not(:disabled) { background: var(--danger-soft); color: var(--danger); }
.btn-block { width: 100%; }

/* 提示条 */
.alert {
  display: none; gap: 8px; align-items: flex-start;
  padding: 9px 12px; border-radius: var(--radius); font-size: 13px; line-height: 1.5;
  background: var(--danger-soft); color: var(--danger); border: 1px solid #f6d5d0;
}
.alert.show { display: flex; }

/* toast */
.toast {
  position: fixed; left: 50%; top: 22px; z-index: 50;
  transform: translate(-50%, -10px);
  display: flex; align-items: center; gap: 8px;
  padding: 10px 16px; border-radius: 999px;
  background: linear-gradient(92deg, var(--ink), var(--ink2)); color: #fff; font-size: 13.5px;
  box-shadow: 0 12px 28px -12px rgba(167, 139, 250, .9); opacity: 0; pointer-events: none;
  transition: opacity .2s ease, transform .2s ease; max-width: min(90vw, 420px);
}
.toast.show { opacity: 1; transform: translate(-50%, 0); pointer-events: auto; }
.toast button { border: 0; background: transparent; color: inherit; cursor: pointer; font-size: 18px; }
.toast-error { background: var(--danger); }
`;

/* ==================== 首页 ==================== */

// 把域名当作副标题，比 emoji + 大片渐变克制得多
function hostOf(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch (err) {
    return "";
  }
}

async function handleHome(request, env) {
  const links = (await getLinks(env)) || [];

  const cards = links
    .map((l) => {
      const host = hostOf(l.url);
      return `
      <a class="card" href="${escapeHtml(l.url)}" target="_blank" rel="noopener noreferrer">
        <span class="card-icon" style="--accent:${escapeHtml(normalizeColor(l.color))}">${escapeHtml(
        l.icon || "🔗"
      )}</span>
        <span class="card-body">
          <span class="card-title">${escapeHtml(l.title)}</span>
          <span class="card-meta">${escapeHtml(l.desc || host || l.url)}</span>
        </span>
        <svg class="card-arrow" viewBox="0 0 20 20" aria-hidden="true"><path d="M7 4l6 6-6 6" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>
      </a>`;
    })
    .join("");

  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light">
  <title>${escapeHtml(SITE_NAME)}</title>
  ${FAVICON_LINK}
  <style>${APP_CSS}
    html {
      -webkit-touch-callout: none;
      -webkit-user-select: none;
      user-select: none;
    }
  </style>
  <script>
    document.addEventListener("contextmenu", (event) => event.preventDefault());
    document.addEventListener("copy", (event) => event.preventDefault());
  </script>
</head>
<body>
  <div class="bg-deco" aria-hidden="true">
    <span>🕊</span><span>💜</span><span>✨</span><span>🌸</span><span>⭐</span>
  </div>

  <div class="shell">
    <div class="topbar">
      <a class="brand" href="/"><span class="brand-dot" aria-hidden="true"></span>${escapeHtml(SITE_NAME)}</a>
      <a class="topbar-link" href="/admin">管理</a>
    </div>

    <main>
      <div class="hero">
        <div class="avatar" aria-hidden="true">🕊</div>
        <div>
          <h1 class="display">常用站点</h1>
          <p class="lede">点击卡片即可跳转- ( ゜- ゜)つロ</p>
        </div>
      </div>

      <div class="grid">
        ${
          cards ||
          `<div class="empty">
            <p class="empty-title">还没有添加链接</p>
            <p class="empty-desc">到 <a href="/admin">管理后台</a> 添加第一条吧 ~</p>
          </div>`
        }
      </div>
    </main>

    <footer class="footer">
      <span>${escapeHtml(SITE_NAME)}</span>
      <span class="footer-sep" aria-hidden="true"></span>
      <span>${links.length} 个链接</span>
    </footer>
  </div>
</body>
</html>`;

  return new Response(html, {
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/* ==================== 管理后台 ==================== */

// 后台样式：同一套设计变量，桌面用表格、窄屏用卡片，避免横向滚动
const ADMIN_CSS = `
.panel {
  margin-top: 24px; background: var(--surface);
  border: 1px solid rgba(255, 255, 255, .85); border-radius: var(--radius-lg);
  box-shadow: var(--shadow-sm); overflow: hidden;
  backdrop-filter: blur(10px);
}
.panel-head {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  padding: 14px 18px; border-bottom: 1px solid var(--border);
}
.panel-head > div { min-width: 0; }
.panel-head h2 { font-size: 14.5px; }
.panel-head p { font-size: 12.5px; color: var(--muted); margin-top: 1px; }
.count {
  flex: none; white-space: nowrap;
  font-size: 12px; font-weight: 600; color: var(--ink2); background: var(--accent-soft);
  border: 1px solid var(--border); border-radius: 999px; padding: 2px 10px;
}
table { width: 100%; border-collapse: collapse; }
thead th {
  padding: 9px 14px; text-align: left; font-size: 11.5px; font-weight: 600;
  letter-spacing: .04em; text-transform: uppercase; color: var(--faint);
  background: var(--surface-2); border-bottom: 1px solid var(--border); white-space: nowrap;
}
tbody td { padding: 9px 14px; border-bottom: 1px solid var(--border); vertical-align: middle; }
tbody tr:last-child td { border-bottom: 0; }
tbody tr:hover { background: #fffaff; }

/* 排序 */
.drag-cell { width: 108px; }
.drag-cell .row-actions { gap: 1px; }
.drag-handle {
  cursor: grab; user-select: none; color: var(--faint); font-size: 16px;
  line-height: 1; padding: 6px 5px; border-radius: 7px;
}
.drag-handle:hover { color: var(--accent); background: rgba(168, 85, 247, .1); }
.drag-handle:active { cursor: grabbing; }
.icon-btn {
  border: 0; background: transparent; cursor: pointer; line-height: 1;
  color: var(--muted); font-size: 11px; padding: 8px 9px; border-radius: 7px;
}
.icon-btn:hover:not(:disabled) { color: var(--ink); background: rgba(236, 72, 153, .12); }
.icon-btn:disabled { opacity: .22; cursor: not-allowed; }
tr.dragging { opacity: .45; }
tr.drop-above td { box-shadow: inset 0 2px 0 0 var(--accent); }
tr.drop-below td { box-shadow: inset 0 -2px 0 0 var(--accent); }

/* 排序未保存时的浮动提示条 */
.order-bar {
  position: fixed; left: 50%; bottom: 22px; z-index: 60;
  transform: translate(-50%, 12px);
  display: none; align-items: center; gap: 12px;
  padding: 10px 12px 10px 18px; border-radius: 999px;
  background: var(--surface-solid); border: 1px solid var(--border-strong);
  box-shadow: var(--shadow); font-size: 13.5px; color: var(--text);
  transition: opacity .2s ease, transform .2s ease;
}
.order-bar.show { display: flex; }
.order-bar b { color: var(--ink); }
.order-bar .btn { padding: 6px 14px; font-size: 13px; }
td.col-actions { white-space: nowrap; text-align: right; }
.cell-input { padding: 7px 9px; font-size: 13.5px; }
.icon-cell { width: 62px; }
.icon-cell .cell-input { text-align: center; padding: 7px 4px; font-size: 16px; }
.color-cell { width: 46px; }
input[type="color"] {
  width: 34px; height: 32px; padding: 2px; cursor: pointer;
  border: 1px solid var(--border-strong); border-radius: 9px; background: var(--surface-solid);
}
.row-actions { display: inline-flex; gap: 2px; }
.empty-row { padding: 34px 18px; text-align: center; color: var(--muted); font-size: 13.5px; }

.add-form { padding: 18px; border-top: 1px solid var(--border); background: rgba(251, 242, 249, .7); }
.add-grid { display: grid; grid-template-columns: 64px 1.1fr 1.4fr 1fr 52px auto; gap: 10px; align-items: end; }
.add-grid .field label { font-size: 11.5px; }

@media (max-width: 900px) {
  .add-grid { grid-template-columns: 1fr 1fr; }
  .add-grid .field-wide { grid-column: 1 / -1; }
}
@media (max-width: 760px) {
  .shell { padding: 0 16px 40px; }
  main { padding-top: 26px; }
  thead { display: none; }
  table, tbody { display: block; }
  tbody tr {
    display: grid; grid-template-columns: 1fr 1fr; gap: 11px 12px;
    padding: 14px 16px; border-bottom: 1px solid var(--border);
  }
  tbody tr:last-child { border-bottom: 0; }
  tbody tr:hover { background: transparent; }
  tbody td { display: block; padding: 0; border: 0; min-width: 0; }
  tbody td::before {
    content: attr(data-label); display: block;
    font-size: 11px; letter-spacing: .04em; text-transform: uppercase;
    color: var(--faint); margin-bottom: 3px;
  }
  /* 图标做成小尺寸，和标题同一行，不会撑出一大块空白
     （只作用于表格行，新增表单里的图标框保持正常宽度） */
  .icon-cell { grid-column: 1 / -1; }
  .icon-cell::before { display: none; }
  tbody .icon-cell .cell-input {
    width: 46px; text-align: center; font-size: 15px; padding: 6px 4px;
  }
  .color-cell { grid-column: auto; }
  /* 排序独占一行，放在卡片顶部右侧好点按。
     必须清掉桌面端的固定宽度，否则这一格只有 108px 宽。 */
  .drag-cell { grid-column: 1 / -1; width: auto; }
  .drag-cell::before { display: none; }
  .drag-cell .row-actions { justify-content: flex-end; }
  .drag-handle { font-size: 18px; padding: 6px 8px; }
  .icon-btn { font-size: 13px; padding: 8px 12px; }
  .col-actions { grid-column: 1 / -1; padding-top: 3px; }
  .col-actions::before { display: none; }
  .row-actions { display: flex; gap: 8px; }
  .row-actions .btn {
    flex: 1; justify-content: center;
    border: 1px solid var(--border-strong); background: var(--surface); color: var(--muted);
  }
  .row-actions .btn-danger { color: var(--danger); border-color: #f0d2cd; }
  .add-grid { grid-template-columns: 1fr 1fr; }
  .add-grid .field-wide { grid-column: 1 / -1; }
  .topbar-user { display: none; }
  .display { font-size: 24px; }
  /* 窄屏放不下长说明，只留一句 */
  .panel-head p { display: none; }
}
`;

const ADMIN_JS = `
const toastEl = document.getElementById("toast");
const toastMessage = document.getElementById("toast-message");
let toastTimer = null;
function hideToast() {
  toastEl.className = "toast";
  clearTimeout(toastTimer);
}
document.getElementById("toast-close").addEventListener("click", hideToast);
function toast(text, isError) {
  toastMessage.textContent = text;
  toastEl.className = "toast show" + (isError ? " toast-error" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(hideToast, 4000);
}

async function responseData(res) {
  if (res.status === 401) {
    toast("登录已过期，正在跳转通行证…", true);
    setTimeout(() => location.replace(location.pathname + location.search), 900);
    throw new Error("unauthorized");
  }
  let body = null;
  try { body = await res.json(); } catch (err) {}
  if (!res.ok) {
    const messages = {
      403: "当前账号无权限或身份校验失败，请刷新页面",
      429: "操作过于频繁，请稍后重试",
      503: "认证服务暂时不可用，请稍后重试",
    };
    throw new Error(messages[res.status] ||
      (typeof body?.error === "string" ? body.error : body?.error?.message) ||
      ("HTTP " + res.status));
  }
  return body;
}

// 写操作使用当前应用会话及 SDK 生成的 CSRF 令牌。
async function api(method, data, path) {
  let csrf, res;
  try {
    csrf = await fetch("/auth/csrf", { cache: "no-store", credentials: "same-origin" });
  } catch (err) {
    throw new Error("网络错误，请重试");
  }
  const { data: { csrfToken } } = await responseData(csrf);
  try {
    res = await fetch(path || "/api/links", {
      method: method,
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
      body: JSON.stringify(data),
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch (err) {
    throw new Error("网络错误，请重试");
  }
  return responseData(res);
}

document.querySelectorAll(".btn-save").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const row = btn.closest("tr");
    btn.disabled = true;
    try {
      await api("PUT", {
        id: row.dataset.id,
        icon: row.querySelector(".icon-input").value,
        title: row.querySelector(".title-input").value,
        url: row.querySelector(".url-input").value,
        desc: row.querySelector(".desc-input").value,
        color: row.querySelector(".color-input").value,
      });
      toast("已保存");
    } catch (err) {
      if (err.message !== "unauthorized") toast("保存失败：" + err.message, true);
    }
    btn.disabled = false;
  });
});

document.querySelectorAll(".btn-del").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const row = btn.closest("tr");
    const title = row.querySelector(".title-input").value;
    if (!confirm("确定删除「" + title + "」？")) return;
    btn.disabled = true;
    try {
      await api("DELETE", { id: row.dataset.id });
      row.remove();
      toast("已删除");
    } catch (err) {
      if (err.message !== "unauthorized") toast("删除失败：" + err.message, true);
      btn.disabled = false;
    }
  });
});

const addBtn = document.getElementById("btn-add");
addBtn.addEventListener("click", async () => {
  const val = (id) => document.getElementById(id).value;
  const data = {
    icon: val("new-icon") || "🔗",
    title: val("new-title").trim(),
    url: val("new-url").trim(),
    desc: val("new-desc").trim(),
    color: val("new-color"),
  };
  if (!data.title || !data.url) {
    toast("标题和链接不能为空", true);
    return;
  }
  addBtn.disabled = true;
  try {
    await api("POST", data);
    location.reload();
  } catch (err) {
    if (err.message !== "unauthorized") toast("添加失败：" + err.message, true);
    addBtn.disabled = false;
  }
});

/* ==================== 排序（拖拽 / 上移下移） ==================== */

const tbody = document.getElementById("tbody");
const orderBar = document.getElementById("order-bar");
let orderDirty = false;

function rowsInOrder() {
  return [...tbody.querySelectorAll("tr[data-id]")];
}

function markOrderDirty() {
  orderDirty = true;
  orderBar.classList.add("show");
  syncMoveButtons();
}

function syncMoveButtons() {
  // 只按顺序控制按钮可用性，不改动行内容，避免覆盖用户正在编辑的输入
  const rows = rowsInOrder();
  rows.forEach((row, i) => {
    const up = row.querySelector(".btn-up");
    const down = row.querySelector(".btn-down");
    if (up) up.disabled = i === 0;
    if (down) down.disabled = i === rows.length - 1;
  });
}

function moveRow(row, delta) {
  const rows = rowsInOrder();
  const i = rows.indexOf(row);
  const j = i + delta;
  if (i === -1 || j < 0 || j >= rows.length) return;
  if (delta < 0) tbody.insertBefore(row, rows[j]);
  else tbody.insertBefore(rows[j], row);
  markOrderDirty();
  row.scrollIntoView({ block: "nearest" });
}

function currentOrder() {
  return rowsInOrder().map((r) => r.dataset.id);
}

async function saveOrder() {
  const btn = document.getElementById("btn-order-save");
  btn.disabled = true;
  try {
    await api("PATCH", { order: currentOrder() });
    orderDirty = false;
    orderBar.classList.remove("show");
    toast("顺序已保存");
  } catch (err) {
    if (err.message !== "unauthorized") toast("保存顺序失败：" + err.message, true);
  }
  btn.disabled = false;
  syncMoveButtons();
}

tbody.addEventListener("click", (e) => {
  const up = e.target.closest(".btn-up");
  const down = e.target.closest(".btn-down");
  if (up) moveRow(up.closest("tr"), -1);
  else if (down) moveRow(down.closest("tr"), 1);
});

document.getElementById("btn-order-save").addEventListener("click", saveOrder);
document.getElementById("btn-order-cancel").addEventListener("click", () => location.reload());

// 键盘也能排序：聚焦某行输入后按 Alt + ↑/↓
tbody.addEventListener("keydown", (e) => {
  if (!e.altKey || (e.key !== "ArrowUp" && e.key !== "ArrowDown")) return;
  const row = e.target.closest("tr");
  if (!row) return;
  e.preventDefault();
  moveRow(row, e.key === "ArrowUp" ? -1 : 1);
  // 移动后把焦点还给同一行里对应的输入框，方便连续调整
  const cls = [...e.target.classList].find((c) => c.endsWith("-input"));
  if (cls) {
    const again = row.querySelector("." + cls);
    if (again) again.focus();
  }
});

// 拖拽排序（鼠标）：用事件委托，行是渲染时生成的
let dragRow = null;
tbody.addEventListener("dragstart", (e) => {
  const handle = e.target.closest(".drag-handle");
  if (!handle) {
    e.preventDefault();
    return;
  }
  dragRow = handle.closest("tr");
  dragRow.classList.add("dragging");
  if (e.dataTransfer) {
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/plain", dragRow.dataset.id || "");
  }
});
tbody.addEventListener("dragover", (e) => {
  if (!dragRow) return;
  const over = e.target.closest("tr");
  if (!over || over === dragRow) return;
  e.preventDefault();
  if (e.dataTransfer) e.dataTransfer.dropEffect = "move";
  const rect = over.getBoundingClientRect();
  const after = e.clientY > rect.top + rect.height / 2;
  rowsInOrder().forEach((r) => r.classList.remove("drop-above", "drop-below"));
  over.classList.add(after ? "drop-below" : "drop-above");
});
tbody.addEventListener("drop", (e) => {
  if (!dragRow) return;
  const over = e.target.closest("tr");
  if (!over || over === dragRow) return;
  e.preventDefault();
  const rect = over.getBoundingClientRect();
  const after = e.clientY > rect.top + rect.height / 2;
  tbody.insertBefore(dragRow, after ? over.nextSibling : over);
  markOrderDirty();
});
tbody.addEventListener("dragend", () => {
  if (dragRow) dragRow.classList.remove("dragging");
  rowsInOrder().forEach((r) => r.classList.remove("drop-above", "drop-below"));
  dragRow = null;
});

syncMoveButtons();

`;


// 登录浮层专用样式：沿用同一套设计变量，保持全站观感一致
const AUTH_CSS = `
.auth-wrap { min-height: 100vh; display: grid; place-items: center; padding: 24px; }
.auth-card {
  width: 100%; max-width: 376px; background: var(--surface);
  border: 1px solid rgba(255, 255, 255, .9); border-radius: 22px;
  box-shadow: var(--shadow); padding: 28px;
  backdrop-filter: blur(12px);
}
.auth-head { display: flex; align-items: center; gap: 12px; margin-bottom: 22px; }
.auth-mark {
  flex: none; width: 40px; height: 40px; border-radius: 13px;
  background: linear-gradient(135deg, #fbcfe8, #ddd6fe);
  display: grid; place-items: center; font-size: 20px; line-height: 1;
  border: 2px solid #fff;
  box-shadow: 0 8px 18px -10px rgba(167, 139, 250, .9);
}
.auth-head h1 {
  font-size: 16px;
  background: linear-gradient(92deg, var(--ink), var(--ink2));
  -webkit-background-clip: text; background-clip: text;
  -webkit-text-fill-color: transparent; color: transparent;
  display: inline-block;
}
.auth-head p { font-size: 12.5px; color: var(--muted); margin-top: 1px; }
.auth-form { display: flex; flex-direction: column; gap: 14px; }
.auth-foot {
  margin-top: 20px; padding-top: 16px; border-top: 1px solid var(--border);
  display: flex; justify-content: space-between; align-items: center;
  font-size: 12.5px; color: var(--faint);
}
.auth-foot a { color: var(--muted); text-decoration: none; }
.auth-foot a:hover { color: var(--ink); }
`;

function authPage(title, message, login = false, returnTo = "/admin", account = false) {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light">
  <title>${escapeHtml(title)} · ${SITE_NAME}</title>
  ${FAVICON_LINK}
  <meta name="robots" content="noindex">
  <style>${APP_CSS}${AUTH_CSS}</style>
  <script type="module" src="/assets/1017k-ui.js"></script>
</head>
<body>
  <div class="auth-wrap">
    <div class="auth-card">
      <div class="auth-head">
        <span class="auth-mark" aria-hidden="true">🕊</span>
        <div><h1>${escapeHtml(title)}</h1><p>${SITE_NAME}</p></div>
      </div>
      <div class="auth-form">
        <p>${escapeHtml(message)}</p>
        ${login ? `<key1017-login-button theme="light" return-to="${escapeHtml(returnTo)}"></key1017-login-button>` : ""}
        ${account ? `<key1017-account theme="light" return-to="/admin"></key1017-account>` : ""}
      </div>
      <div class="auth-foot"><a href="/">← 返回首页</a></div>
    </div>
  </div>
</body>
</html>`;
}

function adminAuthFailure(response, request, returnTo) {
  if (response.status === 303) return response;
  const url = new URL(request.url);
  const messages = {
    400: ["身份验证失败", "请从应用正式 HTTPS 地址访问管理后台。"],
    401: ["登录管理后台", "请使用 1017K 统一通行证登录。"],
    403: ["无管理权限", "请联系管理员为当前账号授予导航管理权限。"],
    429: ["登录次数过多", "请稍后重试。"],
    503: ["认证服务不可用", "请稍后重试或联系管理员检查认证配置。"],
  };
  const [title, message] = messages[response.status] || ["身份验证失败", "请稍后重试。"];
  return noStoreHtml(
    authPage(title, message, response.status === 401, returnTo ?? url.pathname + url.search, response.status === 403),
    response.status,
    response.headers
  );
}

async function handleAdmin(request, env) {
  if (request.method !== "GET") return jsonResponse({ error: "Method not allowed" }, 405);
  let guard;
  try {
    const key = create1017Key(env);
    guard = await key.requireUser(request, { ...ADMIN_ACCESS, mode: "page" });
  } catch (error) {
    return adminAuthFailure(authErrorResponse(error), request);
  }
  if (!guard.ok) return adminAuthFailure(guard.response, request);

  const links = (await getLinks(env)) || [];

  const rows = links
    .map(
      (l, i) => `
        <tr data-id="${escapeHtml(l.id)}" draggable="false">
          <td class="drag-cell" data-label="排序">
            <span class="row-actions">
              <span class="drag-handle" draggable="true" title="拖动排序" aria-hidden="true">⠿</span>
              <button class="icon-btn btn-up" type="button" title="上移" aria-label="上移">▲</button>
              <button class="icon-btn btn-down" type="button" title="下移" aria-label="下移">▼</button>
            </span>
          </td>
          <td class="icon-cell" data-label="图标">
            <input class="input cell-input icon-input" type="text" value="${escapeHtml(l.icon || "🔗")}" aria-label="图标">
          </td>
          <td data-label="标题">
            <input class="input cell-input title-input" type="text" value="${escapeHtml(l.title)}" aria-label="标题">
          </td>
          <td data-label="链接">
            <input class="input cell-input url-input" type="text" value="${escapeHtml(l.url)}" aria-label="链接">
          </td>
          <td data-label="描述">
            <input class="input cell-input desc-input" type="text" value="${escapeHtml(l.desc || "")}" aria-label="描述">
          </td>
          <td class="color-cell" data-label="颜色">
            <input type="color" class="color-input" value="${escapeHtml(normalizeColor(l.color))}" aria-label="颜色">
          </td>
          <td class="col-actions" data-label="操作">
            <span class="row-actions">
              <button class="btn btn-quiet btn-save" type="button">保存</button>
              <button class="btn btn-danger btn-del" type="button">删除</button>
            </span>
          </td>
        </tr>`
    )
    .join("");

  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light">
  <title>管理后台 · ${escapeHtml(SITE_NAME)}</title>
  ${FAVICON_LINK}
  <meta name="robots" content="noindex">
  <style>${APP_CSS}${ADMIN_CSS}</style>
  <script type="module" src="/assets/1017k-ui.js"></script>
</head>
<body>
  <div class="shell">
    <div class="topbar">
      <a class="brand" href="/"><span class="brand-dot" aria-hidden="true"></span>${escapeHtml(SITE_NAME)}</a>
      <span class="topbar-actions">
        <key1017-account theme="light" compact></key1017-account>
      </span>
    </div>

    <main>
      <p class="eyebrow">管理</p>
      <h1 class="display">链接</h1>
      <p class="lede">改动保存后立即生效，首页与后台都会同步更新。</p>

      <section class="panel">
        <div class="panel-head">
          <div>
            <h2>全部链接</h2>
            <p>改内容点该行的「保存」；调顺序拖左侧手柄，或用 ▲▼</p>
          </div>
          <span class="count">${links.length} 条</span>
        </div>

        <table>
          <thead>
            <tr>
              <th>排序</th><th>图标</th><th>标题</th><th>链接</th><th>描述</th><th>颜色</th><th style="text-align:right">操作</th>
            </tr>
          </thead>
          <tbody id="tbody">
${rows || `<tr><td class="empty-row" colspan="7">还没有链接，用下面的表单添加第一条。</td></tr>`}
          </tbody>
        </table>

        <div class="add-form">
          <div class="add-grid">
            <div class="field">
              <label for="new-icon">图标</label>
              <input class="input" id="new-icon" type="text" value="🔗" style="text-align:center">
            </div>
            <div class="field">
              <label for="new-title">标题</label>
              <input class="input" id="new-title" type="text" placeholder="网站名称">
            </div>
            <div class="field field-wide">
              <label for="new-url">链接</label>
              <input class="input" id="new-url" type="text" placeholder="https://example.com" spellcheck="false">
            </div>
            <div class="field">
              <label for="new-desc">描述</label>
              <input class="input" id="new-desc" type="text" placeholder="可选">
            </div>
            <div class="field">
              <label for="new-color">颜色</label>
              <input type="color" id="new-color" value="#a78bfa">
            </div>
            <div class="field">
              <button class="btn btn-primary" type="button" id="btn-add">添加</button>
            </div>
          </div>
        </div>
      </section>
    </main>
  </div>

  <div class="order-bar" id="order-bar" role="status" aria-live="polite">
    <span>顺序已调整，<b>还没保存</b></span>
    <button class="btn btn-ghost" type="button" id="btn-order-cancel">还原</button>
    <button class="btn btn-primary" type="button" id="btn-order-save">保存顺序</button>
  </div>
  <div class="toast" id="toast" role="status" aria-live="polite"><span id="toast-message"></span><button id="toast-close" type="button" aria-label="关闭提示">×</button></div>
  <script>${ADMIN_JS}</script>
</body>
</html>`;

  return noStoreHtml(html);
}
