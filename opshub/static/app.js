"use strict";
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const channel = "BroadcastChannel" in window ? new BroadcastChannel("opshub") : null;

// Splash: only as long as the session check takes
const splash = $("[data-splash]");
if (splash) {
  const late = setTimeout(() => location.replace(splash.dataset.next), 2500);
  fetch(splash.dataset.splash).then((r) => r.json()).then((d) => { clearTimeout(late); location.replace(d.to); }).catch(() => {});
}

// Session countdown. The server ends the session by itself; this only shows it.
const session = $("[data-expires]");
if (session) {
  const end = Date.now() + Number(session.dataset.expires) * 1000;
  const dialog = $("#ending");
  let warned = false;
  const tick = () => {
    const left = Math.max(0, Math.ceil((end - Date.now()) / 1000));
    const text = Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0");
    $$("[data-left]").forEach((e) => { e.textContent = text; });
    if (left <= 300 && !warned) { warned = true; if (!dialog.open) dialog.showModal(); }
    if (!left) { keepDrafts(); location.replace("/sign-in?m=ended"); }
  };
  setInterval(tick, 1000);
  document.addEventListener("visibilitychange", tick);
  window.addEventListener("pageshow", (e) => { if (e.persisted) location.reload(); });
  tick();
}
if (channel) {
  channel.onmessage = (e) => { if (e.data === "out" && session) location.replace("/sign-in?m=signed-out"); };
  $$('form[action="/sign-out"]').forEach((f) => f.addEventListener("submit", () => channel.postMessage("out")));
}

// Unsaved settings survive the end of a session, in this browser tab only
function keepDrafts() {
  const form = $('form.stack-l');
  if (!form || !form.dataset.changed) return;
  const data = {};
  $$("input:not([type=hidden]), textarea", form).forEach((e, i) => { data[i] = e.type === "checkbox" ? e.checked : e.value; });
  sessionStorage.setItem("settings", JSON.stringify(data));
}
const settings = $("form.stack-l");
if (settings) {
  settings.addEventListener("input", () => { settings.dataset.changed = "1"; });
  const draft = JSON.parse(sessionStorage.getItem("settings") || "null");
  sessionStorage.removeItem("settings");
  if (draft) $$("input:not([type=hidden]), textarea", settings).forEach((e, i) => { if (e.type === "checkbox") e.checked = draft[i]; else e.value = draft[i]; });
}

// Forms: ask before a removal, and send only once
$$("form").forEach((form) => form.addEventListener("submit", (e) => {
  if (form.dataset.confirm && !form.dataset.sure) {
    e.preventDefault();
    const box = $("#ask");
    $("#ask-text").textContent = form.dataset.confirm;
    $("[data-yes]", box).onclick = () => { form.dataset.sure = "1"; box.close(); form.requestSubmit(); };
    box.showModal();
    return;
  }
  if (e.submitter && "file" in e.submitter.dataset) return;  // a download leaves the page as it is
  setTimeout(() => $$("button", form).forEach((b) => { b.disabled = true; }), 0);
}));
window.addEventListener("pageshow", () => $$("button:disabled").forEach((b) => { b.disabled = false; }));
$$("[data-close]").forEach((b) => b.addEventListener("click", () => b.closest("dialog").close()));
document.addEventListener("click", (e) => { const m = $(".menu[open]"); if (m && !m.contains(e.target)) m.open = false; });

// Lists and ticks apply at once
$$("[data-go]").forEach((e) => e.addEventListener("change", () => e.form.requestSubmit()));
$$("[data-go-button]").forEach((b) => { b.hidden = true; });

$$("[data-show]").forEach((b) => {
  b.hidden = false;
  b.addEventListener("click", () => {
    const input = document.getElementById(b.dataset.show), hide = input.type === "text";
    input.type = hide ? "password" : "text";
    b.textContent = hide ? "Show" : "Hide";
  });
});
const code = $("[data-code]");
if (code) code.addEventListener("input", () => { if (/^\d{6}$/.test(code.value.replace(/\s/g, ""))) code.form.requestSubmit(); });

const strength = $("[data-strength]");
if (strength) {
  const bar = document.createElement("meter"), text = document.createElement("p");
  bar.className = "meter"; bar.max = 4; bar.low = 2; bar.high = 3; bar.optimum = 4; bar.setAttribute("aria-label", "Password strength");
  text.className = "help"; text.setAttribute("role", "status");
  bar.hidden = true;
  strength.closest(".field").append(bar, text);
  strength.addEventListener("input", () => {
    const v = strength.value, n = v.length < 12 || new Set(v).size < 6 ? 1 : v.length < 16 ? 2 : v.length < 20 ? 3 : 4;
    bar.hidden = !v;
    bar.value = n;
    text.textContent = v ? ["", "Too short or simple", "Fair", "Good", "Strong"][n] : "";
  });
}

const codes = () => $$("#codes li").map((e) => e.textContent).join("\n");
$$("[data-copy]").forEach((b) => b.addEventListener("click", () => navigator.clipboard.writeText(codes())
  .then(() => { $("#copied").textContent = "Copied."; }, () => { $("#copied").textContent = "Copy did not work. Please use Download."; })));
$$("[data-download]").forEach((b) => b.addEventListener("click", () => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([codes() + "\n"], { type: "text/plain" }));
  a.download = "ops-hub-recovery-codes.txt";
  a.click();
}));
