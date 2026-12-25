const token = (v) => typeof v === "string" && /^[\w-]{43}$/.test(v);
const text = (v) => typeof v === "string" && v.length > 0 && v.length <= 128;
const appId = (v) => typeof v === "string" && /^[a-z][a-z0-9-]{0,31}$/.test(v);
function logoutTarget(value) {
  // The same-origin SDK verifies the configured AUTH_ORIGIN before responding.
  if (typeof value !== "string") return null;
  try {
    const url = new URL(value);
    const transaction = url.searchParams.get("t");
    if (
      url.protocol === "https:" &&
      url.origin !== location.origin &&
      token(transaction) &&
      value === url.origin + "/logout?t=" + transaction
    )
      return value;
  } catch {}
  return null;
}
function safe(p) {
  try {
    if (!p || new TextEncoder().encode(p).length > 512) return "/";
    const raw = p;
    for (let i = 0; i < 5; i++) {
      if (
        !/^\/(?!\/)/.test(p) ||
        /[\\#\x00-\x1f]/.test(p) ||
        /^\/auth(?:\/|$)/i.test(new URL(p, location.origin).pathname)
      )
        return "/";
      if (!/%[a-f0-9]{2}/i.test(p)) return raw;
      p = decodeURIComponent(p);
    }
  } catch {}
  return "/";
}
const messages = {
  401: "登录已失效",
  403: "没有访问权限",
  429: "请求过多，请稍后再试",
  503: "账号服务暂不可用",
  offline: "网络已断开",
  timeout: "请求超时",
  revoke_unknown: "本地已退出，远程撤销未确认",
};
async function api(path, signal, csrf) {
  let r, j;
  try {
    r = await fetch("/auth/" + path, {
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.any([signal, AbortSignal.timeout(6000)]),
      ...(csrf ? { method: "POST", headers: { "X-CSRF-Token": csrf } } : {}),
    });
    if (!/^application\/json(?:;|$)/i.test(r.headers.get("content-type")))
      throw 503;
    j = await r.json();
  } catch (e) {
    throw e.message === "offline"
      ? "offline"
      : e.name === "TimeoutError"
        ? "timeout"
        : navigator.onLine
          ? 503
          : "offline";
  }
  if (!r.ok) {
    if (
      j?.ok !== false ||
      !text(j.error?.code) ||
      typeof j.error.message !== "string"
    )
      throw 503;
    throw j.error.code === "revoke_unknown" ? "revoke_unknown" : r.status;
  }
  if (r.status !== 200 || j?.ok !== true || !j.data) throw 503;
  return j.data;
}
let inflight,
  channel,
  watch,
  epoch = 0;
const accounts = new Set();
function refresh(force = false) {
  if (force) {
    inflight?.controller.abort();
    inflight = null;
  }
  if (inflight) return inflight.promise;
  const controller = new AbortController(),
    version = ++epoch;
  const promise = api("me", controller.signal)
    .then(({ user: u }) => {
      if (
        !u ||
        ![u.id, u.username, u.displayName, u.role].every(text) ||
        !appId(u.appId) ||
        !Array.isArray(u.permissions) ||
        !u.permissions.every(text) ||
        !Number.isSafeInteger(u.sessionExpiresAt) ||
        u.sessionExpiresAt <= Date.now() / 1000 ||
        !(
          u.avatar === null ||
          (typeof u.avatar === "string" &&
            u.avatar.length > 0 &&
            u.avatar.length <= 2048)
        )
      )
        throw 503;
      return { user: u };
    })
    .catch((error) => ({ error }))
    .then((state) => {
      if (version !== epoch) return;
      inflight = null;
      for (const a of accounts) a.render(state);
    });
  inflight = { controller, promise };
  return promise;
}
function listen() {
  watch = new AbortController();
  for (const name of ["focus", "online", "pageshow"])
    window.addEventListener(
      name,
      (e) => {
        if (name !== "pageshow" || e.persisted) refresh();
      },
      { signal: watch.signal },
    );
  if ("BroadcastChannel" in window) {
    channel = new BroadcastChannel("1017k-v1");
    channel.onmessage = () => refresh(true);
  }
}
function el(tag, value, cls) {
  const e = document.createElement(tag);
  if (value != null) e.textContent = value;
  if (cls) e.className = cls;
  return e;
}
function btn(label, fn, cls) {
  const b = el("button", label, cls);
  b.type = "button";
  b.addEventListener("click", fn);
  return b;
}
function link(label, href) {
  const a = el("a", label);
  a.href = href;
  a.target = "_top";
  return a;
}
function portrait(name, url) {
  const icon = el("span", Array.from(name)[0], "portrait");
  try {
    const u = new URL(url);
    if (
      u.origin === location.origin &&
      !u.username &&
      !u.password &&
      u.protocol === "https:"
    ) {
      const img = el("img");
      img.alt = "";
      img.referrerPolicy = "no-referrer";
      img.onload = () => icon.replaceChildren(img);
      img.src = u.href;
    }
  } catch {}
  return icon;
}
function glyph(name) {
  const paths = {
    profile:
      "M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M4 21v-2a5 5 0 0 1 5-5h6a5 5 0 0 1 5 5v2",
    security: "M12 2 4 5v6q0 7 8 11 8-4 8-11V5z M8 12l3 3 5-6",
    apps: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    leave: "M10 3H4v18h6M9 12h12m-5-5 5 5-5 5",
    all: "M8 4h13v12H8z M3 8v12h13 M14 8v3m0 2v.1",
    global: "M3 3h18v18H3z M3 8h18 M10 12l5 5m0-5-5 5",
    down: "M6 9l6 6 6-6",
  };
  const ns = "http://www.w3.org/2000/svg",
    svg = document.createElementNS(ns, "svg"),
    path = document.createElementNS(ns, "path");
  for (const [k, v] of Object.entries({
    width: 18,
    height: 18,
    viewBox: "0 0 24 24",
    stroke: "currentColor",
    fill: "none",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "stroke-width": 1.8,
    "aria-hidden": "true",
  }))
    svg.setAttribute(k, v);
  path.setAttribute("d", paths[name]);
  svg.append(path);
  return svg;
}
const sheet = new CSSStyleSheet();
sheet.replaceSync(`
:host {
  display: inline-flex;
  vertical-align: middle;
  min-height: 44px;
  align-items: center;
  color-scheme: light dark;
  --ui-font: -apple-system, BlinkMacSystemFont, "Segoe UI Variable Text", "Segoe UI", "PingFang SC", "Microsoft YaHei UI", "Microsoft YaHei", "Noto Sans CJK SC", "Noto Sans SC", system-ui, sans-serif;
  font: 500 14px/1.55 var(--ui-font);
  font-kerning: normal;
  font-optical-sizing: auto;
  --bg: light-dark(#fff, #232326);
  --glass: light-dark(#ffffffed, #242427ed);
  --fg: light-dark(#1c1c1e, #f5f5f7);
  --sub: light-dark(#66666e, #b1b1ba);
  --line: light-dark(#3c3c4326, #ebebf526);
  --hover: light-dark(#f2f2f7, #303034);
  --tint: light-dark(#e7f1ff, #163c61);
  --hot: var(--key-accent, light-dark(#005ebd, #78b8ff));
  --primary: var(--key-accent, light-dark(#006bdc, #0a84ff));
  --primary-ink: light-dark(#fff, #0c1928);
  --danger: light-dark(#b81f33, #ff8290);
  color: var(--fg);
}
:host([theme=dark]) { color-scheme: dark; }
:host([theme=light]) { color-scheme: light; }
* { box-sizing: border-box; }
button, a {
  cursor: pointer;
  font: inherit;
  text-decoration: none;
  color: inherit;
  display: flex;
  align-items: center;
  gap: 10px;
  min-height: 44px;
  background: transparent;
  border: 0;
  border-radius: 100px;
  padding: 9px 14px;
  text-align: left;
  overflow-wrap: anywhere;
  transition: background .18s ease, transform .18s ease;
}
button:hover, a:hover { background: var(--hover); }
button:active:not(:disabled), a:active { transform: scale(.98); }
button:disabled { opacity: .6; cursor: wait; }
:focus-visible { outline: 2px solid var(--hot); outline-offset: 2px; }
.primary, .primary:hover { background: var(--primary); color: var(--primary-ink); font-weight: 650; }
.portrait {
  display: grid;
  place-items: center;
  border-radius: 50%;
  width: 32px;
  height: 32px;
  flex: none;
  background: linear-gradient(145deg, #61adff, #0069dc);
  color: #fff;
  font-weight: 650;
  overflow: hidden;
}
img { width: 100%; height: 100%; object-fit: cover; }
.trigger { padding: 5px 9px; background: var(--glass); border: 1px solid var(--line); backdrop-filter: blur(20px) saturate(170%); }
.label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: min(26vw, 154px); }
[popover] {
  position: fixed;
  inset: auto;
  margin: 0;
  max-height: calc(100dvh - 20px);
  width: min(316px, 100vw - 20px);
  padding: 10px;
  background: var(--glass);
  color: var(--fg);
  border: 1px solid var(--line);
  border-radius: 26px;
  backdrop-filter: blur(26px) saturate(170%);
  box-shadow: 0 16px 48px light-dark(#18182826, #0007), 0 2px 7px #00000009;
  overflow: auto;
  overscroll-behavior: contain;
}
[popover] button, [popover] a { width: 100%; border-radius: 16px; }
strong, small, p { display: block; margin: 7px 12px; overflow-wrap: anywhere; }
small, p { color: var(--sub); }
strong { font-size: 17px; }
b { color: var(--hot); }
hr { border: 0; border-top: 1px solid var(--line); margin: 9px 10px; }
svg { flex: none; }
.trigger > svg, [popover] a > svg { color: var(--sub); }
[popover] a { justify-content: flex-start; gap: 12px; }
[popover] a:after {
  content: "";
  width: 6px;
  height: 6px;
  border: 1.5px solid var(--sub);
  border-left: 0;
  border-bottom: 0;
  transform: rotate(45deg);
  margin-left: auto;
  margin-right: 5px;
}
[popover] button.warn { gap: 12px; color: var(--danger); }
[popover] button.warn:hover { background: var(--hover); }
.identity { display: flex; align-items: center; gap: 12px; padding: 9px; }
.identity > div { min-width: 0; }
.identity strong, .identity small { margin: 0; white-space: nowrap; text-overflow: ellipsis; overflow: hidden; }
.identity .portrait { width: 46px; height: 46px; font-size: 19px; }
[popover] .primary { justify-content: center; border-radius: 100px; }
:host([compact]) .label, :host([compact]) .trigger > svg { display: none; }
:host([compact]) .trigger { padding: 5px; }
.sdk-toast[popover] {
  inset: calc(12px + env(safe-area-inset-top)) auto auto 50%;
  transform: translateX(-50%);
  width: min(460px, calc(100vw - 24px));
  border-radius: 24px;
  padding: 12px;
  display: none;
  grid-template-columns: 26px minmax(0, 1fr) 34px;
  align-items: start;
  gap: 10px;
  pointer-events: none;
}
.sdk-toast[popover]:popover-open { display: grid; }
.sdk-toast .toast-icon {
  display: grid;
  place-items: center;
  border-radius: 50%;
  width: 26px;
  height: 26px;
  margin-top: 3px;
  color: var(--danger);
  background: light-dark(#fce7eb,#4d2630);
  font-weight: 700;
}
.sdk-toast output { padding-top: 4px; font-size: 14px; line-height: 1.5; overflow-wrap: anywhere; }
.sdk-toast button {
  width: 34px;
  min-height: 34px;
  height: 34px;
  justify-content: center;
  padding: 0;
  font-size: 23px;
  line-height: 1;
  color: var(--sub);
  pointer-events: auto;
}
@media (max-width: 480px) { .label, .trigger > svg { display: none; } }
@media (prefers-reduced-motion: reduce) { button, a { transition: none; } }
`);
const actions = ["仅退出此应用", "退出此浏览器中的全部应用", "退出所有设备"];
class Base extends HTMLElement {
  constructor() {
    super();
    this.root = this.attachShadow({ mode: "open" });
    this.root.adoptedStyleSheets = [sheet];
  }
  connectedCallback() {
    this.life = new AbortController();
    this.render({});
  }
  disconnectedCallback() {
    this.destroy();
  }
  destroy() {
    clearTimeout(this.toastTimer);
    this.life?.abort();
    this.root.replaceChildren();
  }
  refresh() {
    this.render({});
  }
  login() {
    const a = link(
      this.getAttribute("label") ||
        this.textContent.trim() ||
        "使用 1017K 统一通行证 登录",
      "/auth/login?" +
        new URLSearchParams({
          returnTo: safe(
            this.getAttribute("return-to") ??
              location.pathname + location.search,
          ),
        }),
    );
    a.className = "primary";
    this.root.replaceChildren(a);
  }
  render() {
    this.login();
  }
  notify(message) {
    clearTimeout(this.toastTimer);
    this.root.querySelector(".sdk-toast")?.remove();
    const toast = el("div", null, "sdk-toast");
    toast.popover = "manual";
    const icon = el("span", "!", "toast-icon");
    icon.setAttribute("aria-hidden", "true");
    const output = el("output");
    output.setAttribute("aria-live", "polite");
    output.setAttribute("aria-atomic", "true");
    const dismiss = btn("×", () => {
      clearTimeout(this.toastTimer);
      toast.remove();
    });
    dismiss.setAttribute("aria-label", "关闭提示");
    toast.append(icon, output, dismiss);
    this.root.append(toast);
    toast.showPopover();
    output.textContent = message;
    this.toastTimer = setTimeout(() => toast.remove(), 10000);
  }
  popup(trigger, fill) {
    const box = el("section");
    box.popover = "auto";
    box.role = "dialog";
    box.setAttribute("aria-label", trigger.getAttribute("aria-label"));
    trigger.setAttribute("aria-expanded", "false");
    trigger.setAttribute("aria-haspopup", "dialog");
    const position = () => {
      const r = trigger.getBoundingClientRect(),
        h = innerHeight;
      box.style.left =
        Math.max(
          10,
          Math.min(
            innerWidth - box.offsetWidth - 10,
            r.right - box.offsetWidth,
          ),
        ) + "px";
      box.style.top =
        Math.max(10, Math.min(h - box.offsetHeight - 10, r.bottom + 8)) + "px";
    };
    const items = () =>
      Array.from(box.querySelectorAll("a,button:not(:disabled)"));
    let observer;
    box.addEventListener("toggle", (e) => {
      const open = e.newState === "open";
      trigger.setAttribute("aria-expanded", String(open));
      if (open) {
        observer = new ResizeObserver(position);
        observer.observe(box);
        window.addEventListener("resize", position);
        items()[0]?.focus();
      } else {
        observer?.disconnect();
        window.removeEventListener("resize", position);
      }
    });
    this.life.signal.addEventListener(
      "abort",
      () => {
        observer?.disconnect();
        window.removeEventListener("resize", position);
      },
      { once: true },
    );
    trigger.onclick = () => {
      if (box.matches(":popover-open")) {
        box.hidePopover();
        return;
      }
      box.replaceChildren();
      fill(box);
      box.showPopover();
      position();
    };
    trigger.onkeydown = (e) => {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        trigger.click();
      }
    };
    box.onkeydown = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        box.hidePopover();
        trigger.focus();
      }
      if (e.key.startsWith("Arrow")) {
        e.preventDefault();
        const a = items();
        a[
          (a.indexOf(this.root.activeElement) +
            (/Up|Left/.test(e.key) ? -1 : 1) +
            a.length) %
            a.length
        ]?.focus();
      }
    };
    this.root.replaceChildren(trigger, box);
  }
}
class Account extends Base {
  connectedCallback() {
    super.connectedCallback();
    if (!accounts.size) listen();
    accounts.add(this);
    refresh();
  }
  destroy() {
    super.destroy();
    accounts.delete(this);
    if (!accounts.size) {
      watch?.abort();
      channel?.close();
      inflight?.controller.abort();
      inflight = null;
      epoch++;
    }
  }
  refresh() {
    return refresh();
  }
  render({ user, error }) {
    if (this.busy) return;
    if (error === 401) {
      this.login();
      if (this.current && accounts.values().next().value === this)
        this.notify(messages[401]);
      this.current = null;
      return;
    }
    if (!user) {
      const e = error
        ? btn((messages[error] || messages[503]) + " · 重试", () => refresh())
        : el("small", "加载账号…");
      e.role = "status";
      this.root.replaceChildren(e);
      if (error && accounts.values().next().value === this)
        this.notify(messages[error] || messages[503]);
      return;
    }
    if (
      this.current === JSON.stringify(user) &&
      this.root.querySelector(".trigger")
    )
      return;
    this.current = JSON.stringify(user);
    const trigger = el("button", null, "trigger");
    const username = "@" + user.username;
    trigger.setAttribute("aria-label", "账号 " + username);
    trigger.append(
      portrait(user.username, user.avatar),
      el("span", username, "label"),
    );
    trigger.append(glyph("down"));
    const menu = (box) => {
      const head = el("div", null, "identity"),
        meta = el("div");
      meta.append(el("strong", username), el("small", user.role));
      head.append(portrait(user.username, user.avatar), meta);
      box.replaceChildren(head, el("hr"));
      for (const [section, name] of Object.entries({
        profile: "个人资料",
        security: "安全设置",
        apps: "应用授权",
      })) {
        const item = link(name, "/auth/account?section=" + section);
        item.prepend(glyph(section));
        box.append(item);
      }
      box.append(el("hr"));
      actions.forEach((name, i) => {
        const item = btn(name, () => confirm(box, i), "warn");
        item.prepend(glyph(["leave", "global", "all"][i]));
        box.append(item);
      });
    };
    const confirm = (box, i) => {
      const cancel = btn("取消", () => {
          menu(box);
          box.querySelector("a").focus();
        }),
        submit = btn(
          i ? "前往确认" : "确认退出",
          async () => {
            if (this.busy) return;
            this.busy = true;
            submit.disabled = cancel.disabled = true;
            const signal = this.life.signal;
            try {
              const { csrfToken } = await api("csrf", signal);
              if (!token(csrfToken)) throw 503;
              const data = await api(
                ["logout", "logout-global", "logout-all"][i],
                signal,
                csrfToken,
              );
              if (signal.aborted) return;
              if (!i && data.signedOut === true) {
                channel?.postMessage("refresh");
                window.top.location.href = "/signed-out";
                return;
              }
              const target = logoutTarget(data.continueUrl);
              if (!i || !target) throw 503;
              window.top.location.href = target;
            } catch (e) {
              if (signal.aborted) return;
              box.replaceChildren(
                btn("重新检查", () => {
                  box.hidePopover();
                  refresh(true);
                }),
              );
              this.notify(
                (messages[e] || messages[503]) + "。请重新检查登录状态。",
              );
              if (e === "revoke_unknown") {
                channel?.postMessage("refresh");
                trigger.textContent = "退出未确认";
              }
            } finally {
              this.busy = false;
            }
          },
          "primary",
        );
      box.replaceChildren(
        el("strong", actions[i]),
        el(
          "p",
          [
            "其他应用保持登录，再次访问工作区可能自动登录。",
            "此浏览器的所有应用将退出，其他设备不受影响。",
            "所有设备和应用将退出，需要再次验证身份。",
          ][i],
        ),
        cancel,
        submit,
      );
      cancel.focus();
    };
    this.popup(trigger, menu);
  }
}
for (const [name, ctor] of Object.entries({
  "login-button": Base,
  account: Account,
}))
  if (!customElements.get("key1017-" + name))
    customElements.define("key1017-" + name, ctor);
