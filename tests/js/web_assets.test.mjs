import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import vm from "node:vm";

function eventTarget(extra = {}) {
  const listeners = new Map();
  return Object.assign({
    addEventListener(name, listener) {
      const handlers = listeners.get(name) || [];
      handlers.push(listener);
      listeners.set(name, handlers);
    },
    dispatchEvent(event) {
      for (const listener of listeners.get(event.type) || []) listener(event);
      return true;
    },
    fire(name, detail = {}) {
      this.dispatchEvent({ type: name, ...detail });
    },
    listenerCount(name) { return (listeners.get(name) || []).length; },
  }, extra);
}

function element(dataset = {}, extra = {}) {
  const attributes = new Map();
  const classes = new Set();
  return eventTarget(Object.assign({
    dataset: { ...dataset },
    textContent: "",
    children: [],
    classList: {
      toggle(name, enabled) {
        if (enabled) classes.add(name);
        else classes.delete(name);
      },
      contains(name) { return classes.has(name); },
    },
    getAttribute(name) { return attributes.get(name) ?? null; },
    setAttribute(name, value) { attributes.set(name, String(value)); },
    removeAttribute(name) { attributes.delete(name); },
    hasAttribute(name) { return attributes.has(name); },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    appendChild(child) { this.children.push(child); },
    replaceChildren() { this.children.length = 0; },
  }, extra));
}

function load(name, globals) {
  const filename = resolve(`internal/web/static/${name}.js`);
  vm.runInNewContext(readFileSync(filename, "utf8"), globals, { filename });
}

test("theme init applies the stored choice before paint and accepts only valid clicks", () => {
  let storedTheme = "dark";
  const persisted = [];
  const html = element();
  const dark = element();
  dark.setAttribute("data-pm-theme-set", "dark");
  const light = element();
  light.setAttribute("data-pm-theme-set", "light");
  const document = eventTarget({
    documentElement: html,
    querySelectorAll() { return [dark, light]; },
  });
  load("theme-init", {
    document,
    localStorage: {
      getItem() { return storedTheme; },
      setItem(key, value) { persisted.push([key, value]); },
    },
  });
  assert.equal(html.getAttribute("data-pm-theme"), "dark");
  document.fire("DOMContentLoaded");
  assert.equal(dark.getAttribute("aria-pressed"), "true");
  assert.equal(light.getAttribute("aria-pressed"), "false");

  document.fire("click", { target: { closest() { return light; } } });
  assert.equal(html.getAttribute("data-pm-theme"), "light");
  assert.deepEqual(persisted, [["pm-theme", "light"]]);
  assert.equal(light.getAttribute("aria-pressed"), "true");
  storedTheme = "invalid";
  document.fire("click", { target: { closest() { return null; } } });
  const invalid = element();
  invalid.setAttribute("data-pm-theme-set", "invalid");
  document.fire("click", { target: { closest() { return invalid; } } });
  assert.equal(html.getAttribute("data-pm-theme"), "light");
  assert.equal(persisted.length, 1);
});

test("theme init survives denied storage and defaults unknown choices to system", () => {
  const html = element();
  const document = eventTarget({ documentElement: html, querySelectorAll() { return []; } });
  load("theme-init", {
    document,
    localStorage: {
      getItem() { throw new Error("blocked"); },
      setItem() { throw new Error("blocked"); },
    },
  });
  assert.equal(html.getAttribute("data-pm-theme"), "system");
  document.fire("DOMContentLoaded");
  const light = element();
  light.setAttribute("data-pm-theme-set", "light");
  document.fire("click", { target: { closest() { return light; } } });
  assert.equal(html.getAttribute("data-pm-theme"), "light");

  const other = element();
  load("theme-init", {
    document: eventTarget({ documentElement: other, querySelectorAll() { return []; } }),
    localStorage: { getItem() { return "bogus"; } },
  });
  assert.equal(other.getAttribute("data-pm-theme"), "system");
});

test("locale formatter presents dates, relative time, percentages and duration units", () => {
  const now = Date.now();
  const timeAbsolute = element({ localTime: "absolute" });
  timeAbsolute.setAttribute("datetime", new Date(now - 3600_000).toISOString());
  const timeRelative = element({ localTime: "relative" });
  timeRelative.setAttribute("datetime", new Date(now - 65_000).toISOString());
  const badTime = element({ localTime: "absolute" });
  badTime.setAttribute("datetime", "invalid");
  const number = element({ localNumber: "1234.5" });
  const badNumber = element({ localNumber: "invalid" }, { textContent: "unchanged" });
  const percent = element({ localPercent: "12.5", localPercentLabel: "Rate: %s" });
  const badPercent = element({ localPercent: "NaN" }, { textContent: "unchanged" });
  const durations = [999, 1_000, 60_000, 3_600_000].map((value) => element({ localDurationMs: String(value) }));
  const document = eventTarget({
    readyState: "loading",
    querySelectorAll(selector) {
      if (selector.startsWith("time")) return [timeAbsolute, timeRelative, badTime];
      if (selector === "[data-local-number]") return [number, badNumber];
      if (selector === "[data-local-percent]") return [percent, badPercent];
      if (selector === "[data-local-duration-ms]") return durations;
      return [];
    },
  });
  load("locale-format", { document, Date, Intl, Number, String });
  assert.equal(timeAbsolute.textContent, "");
  document.fire("DOMContentLoaded");
  assert.ok(timeAbsolute.textContent);
  assert.equal(timeAbsolute.getAttribute("title"), timeAbsolute.textContent);
  assert.match(timeRelative.textContent, /minute/i);
  assert.equal(badTime.getAttribute("title"), null);
  assert.ok(number.textContent);
  assert.equal(badNumber.textContent, "unchanged");
  assert.match(percent.getAttribute("aria-label"), /^Rate: /);
  assert.equal(badPercent.textContent, "unchanged");
  for (const [index, unit] of ["ms", "s", "min", "h"].entries()) {
    assert.match(durations[index].textContent, new RegExp(` ${unit}$`));
  }
});

test("locale formatter degrades when Intl is unavailable", () => {
  const time = element({ localTime: "absolute" });
  time.setAttribute("datetime", "2026-01-01T12:00:00Z");
  const percent = element({ localPercent: "25" });
  const number = element({ localNumber: "42" });
  const document = eventTarget({
    readyState: "complete",
    querySelectorAll(selector) {
      if (selector.startsWith("time")) return [time];
      if (selector === "[data-local-percent]") return [percent];
      if (selector === "[data-local-number]") return [number];
      return [];
    },
  });
  load("locale-format", { document, Date, Intl: undefined, Number, String });
  assert.ok(time.textContent);
  assert.equal(percent.textContent, "25%");
  assert.equal(number.textContent, "42");
});

test("locale formatter handles broken Intl implementations and relative time boundaries", () => {
  const absolute = element({ localTime: "absolute" });
  absolute.setAttribute("datetime", "2026-01-01T12:00:00Z");
  const relative = element({ localTime: "relative" });
  relative.setAttribute("datetime", "2026-01-01T12:00:00Z");
  const number = element({ localNumber: "12" });
  const percent = element({ localPercent: "50" });
  const document = eventTarget({
    readyState: "complete",
    querySelectorAll(selector) {
      if (selector.startsWith("time")) return [absolute, relative];
      if (selector === "[data-local-number]") return [number];
      if (selector === "[data-local-percent]") return [percent];
      return [];
    },
  });
  const broken = class { constructor() { throw new Error("Intl blocked"); } };
  load("locale-format", {
    document, Date, Intl: { DateTimeFormat: broken, RelativeTimeFormat: broken, NumberFormat: broken }, Number, String,
  });
  assert.ok(absolute.textContent);
  assert.equal(relative.textContent, "");
  assert.equal(number.textContent, "12");
  assert.equal(percent.textContent, "50%");

  const now = Date.now();
  const times = [30_000, 2 * 3_600_000, 3 * 24 * 3_600_000].map((offset) => {
    const item = element({ localTime: "relative" });
    item.setAttribute("datetime", new Date(now - offset).toISOString());
    return item;
  });
  load("locale-format", {
    document: eventTarget({ readyState: "complete", querySelectorAll(selector) { return selector.startsWith("time") ? times : []; } }),
    Date,
    Intl: {
      DateTimeFormat: class { format() { return "absolute"; } },
      RelativeTimeFormat: class { format(value, unit) { return `${value} ${unit}`; } },
    },
    Number, String,
  });
  assert.match(times[0].textContent, /second/);
  assert.match(times[1].textContent, /hour/);
  assert.match(times[2].textContent, /day/);
});

test("auto refresh waits for idle visible content, supports manual refresh and persists pause", () => {
  const emitted = [];
  const body = eventTarget({ dispatchEvent(event) { emitted.push(event.type); return true; } });
  const target = element({}, { contains(node) { return node === this.focusedNode; } });
  const toggle = element();
  toggle.setAttribute("aria-controls", "table");
  const manual = element();
  const status = element({}, { textContent: "Running" });
  const controls = {
    "[data-auto-refresh-toggle]": toggle,
    "[data-auto-refresh-now]": manual,
    "[data-auto-refresh-status]": status,
  };
  const control = element({
    autoRefreshEvent: "refresh:table",
    autoRefreshIntervalMs: "5000",
    autoRefreshStorageKey: "table:paused",
    autoRefreshRunningClass: "on active",
    autoRefreshPausedClass: "off",
    autoRefreshPausedLabel: "Paused",
  }, { querySelector(selector) { return controls[selector]; } });
  const timers = new Map();
  let nextTimer = 1;
  const stored = new Map();
  const document = eventTarget({
    readyState: "complete", body, hidden: false, visibilityState: "visible", activeElement: null,
    getElementById(id) { return id === "table" ? target : null; },
    querySelectorAll(selector) { return selector === "[data-auto-refresh-control]" ? [control] : []; },
  });
  const window = {
    localStorage: {
      getItem(key) { return stored.get(key); },
      setItem(key, value) { stored.set(key, value); },
    },
    setInterval(callback, period) {
      assert.equal(period, 5000);
      const id = nextTimer++;
      timers.set(id, callback);
      return id;
    },
    clearInterval(id) { timers.delete(id); },
  };
  load("auto-refresh", { document, window, Event: class { constructor(type) { this.type = type; } }, Number });
  assert.equal(timers.size, 1);
  assert.equal(toggle.getAttribute("aria-pressed"), "true");
  assert.equal(toggle.classList.contains("active"), true);
  const tick = [...timers.values()][0];
  tick();
  assert.deepEqual(emitted, ["refresh:table"]);

  target.setAttribute("aria-busy", "true");
  tick();
  target.setAttribute("aria-busy", "false");
  target.focusedNode = {};
  document.activeElement = target.focusedNode;
  tick();
  document.activeElement = null;
  target.querySelector = () => ({ open: true });
  tick();
  assert.equal(emitted.length, 1);
  manual.fire("click");
  assert.equal(emitted.length, 2);

  toggle.fire("click");
  assert.equal(stored.get("table:paused"), "true");
  assert.equal(toggle.getAttribute("aria-pressed"), "false");
  assert.equal(toggle.classList.contains("off"), true);
  assert.equal(status.textContent, "Paused");
  assert.equal(timers.size, 0);
  manual.fire("click");
  assert.equal(emitted.length, 2);
  document.hidden = true;
  toggle.fire("click");
  assert.equal(stored.get("table:paused"), "false");
  assert.equal(timers.size, 0);
  document.hidden = false;
  document.fire("visibilitychange");
  assert.equal(timers.size, 1);
  assert.equal(control.dataset.autoRefreshReady, "true");
});

test("auto refresh ignores incomplete controls and handles denied storage", () => {
  const noToggle = element({ autoRefreshEvent: "refresh", autoRefreshIntervalMs: "0" });
  const toggle = element();
  const control = element({ autoRefreshEvent: "refresh", autoRefreshIntervalMs: "10", autoRefreshStorageKey: "key" }, {
    querySelector(selector) { return selector === "[data-auto-refresh-toggle]" ? toggle : null; },
  });
  const noKeyToggle = element();
  noKeyToggle.getAttribute = undefined;
  const noKey = element({ autoRefreshEvent: "refresh", autoRefreshIntervalMs: "10" }, {
    querySelector(selector) { return selector === "[data-auto-refresh-toggle]" ? noKeyToggle : null; },
  });
  const document = eventTarget({
    readyState: "loading", body: eventTarget(), hidden: false, visibilityState: "visible",
    querySelectorAll() { return [noToggle, control, noKey]; },
  });
  let timerStarted = 0;
  load("auto-refresh", {
    document,
    window: {
      localStorage: { getItem() { throw new Error("denied"); }, setItem() { throw new Error("denied"); } },
      setInterval() { timerStarted++; return timerStarted; },
      clearInterval() {},
    },
    Event: class {}, Number,
  });
  assert.equal(timerStarted, 0);
  document.fire("DOMContentLoaded");
  assert.equal(noToggle.dataset.autoRefreshReady, undefined);
  assert.equal(control.dataset.autoRefreshReady, "true");
  assert.equal(noKey.dataset.autoRefreshReady, "true");
  assert.equal(toggle.getAttribute("aria-pressed"), "true");
  toggle.fire("click");
  assert.equal(toggle.getAttribute("aria-pressed"), "false");
  noKeyToggle.fire("click");
  document.fire("DOMContentLoaded");
  document.fire("visibilitychange");
  assert.equal(timerStarted, 2);
});

test("htmx regions mark requests busy, show actionable errors and clear them after success", () => {
  const body = element();
  const status = element();
  const target = element({
    htmxStatusTarget: "#status",
    htmxLoadingMessage: "Loading",
    htmxSuccessMessage: "Ready",
    htmxErrorMessage: "Request failed",
    htmxTimeoutMessage: "Timed out",
    htmxSwapErrorMessage: "Bad response",
    htmxStaleMessage: "Old data remains",
    htmxRetryLabel: "Retry",
  });
  target.setAttribute("aria-busy", "false");
  target.querySelector = () => target.children.find((child) => child.dataset.htmxErrorState) || null;
  target.querySelectorAll = () => target.children.filter((child) => child.dataset.htmxErrorState);
  target.insertBefore = (child) => {
    target.children.unshift(child);
    child.remove = () => target.children.splice(target.children.indexOf(child), 1);
  };
  const retrySource = element();
  retrySource.setAttribute("hx-trigger", "change changed, reload from:body");
  const document = eventTarget({
    readyState: "complete", body,
    querySelector(selector) { return selector === "#status" ? status : null; },
    createElement() { return element(); },
  });
  const emitted = [];
  body.addEventListener("reload", (event) => emitted.push(event.type));
  load("htmx-regions", {
    document,
    window: {},
    Event: class { constructor(type) { this.type = type; } },
  });
  body.fire("htmx:beforeRequest", { detail: { target } });
  assert.equal(target.getAttribute("aria-busy"), "true");
  assert.equal(status.textContent, "Loading");
  body.fire("htmx:responseError", { detail: { target, elt: retrySource } });
  assert.equal(target.getAttribute("aria-busy"), "false");
  assert.equal(status.textContent, "Request failed");
  assert.equal(target.dataset.htmxErrorVisible, "true");
  const panel = target.querySelector("[data-htmx-error-state]");
  assert.deepEqual(panel.children.map((child) => child.textContent), ["Request failed", "Old data remains", "Retry"]);
  panel.children[2].fire("click");
  assert.deepEqual(emitted, ["reload"]);
  body.fire("htmx:afterRequest", { detail: { target, successful: true } });
  assert.equal(status.textContent, "Ready");
  assert.equal(target.dataset.htmxErrorVisible, undefined);
  assert.equal(panel.children.length, 3);
  assert.equal(target.listenerCount("htmx:beforeRequest"), 0);

  body.fire("htmx:timeout", { detail: { target } });
  assert.equal(status.textContent, "Timed out");
  body.fire("htmx:swapError", { detail: { target } });
  assert.equal(status.textContent, "Bad response");
});

test("htmx regions restore horizontal scroll after swaps", () => {
  const body = element();
  const scroller = element({ preserveScroll: "results" }, { scrollWidth: 400, clientWidth: 100, scrollLeft: 75 });
  const container = element({}, {
    id: "items",
    matches(selector) { return selector === "[data-preserve-scroll-container]"; },
    querySelectorAll() { return [scroller]; },
  });
  let restore;
  const document = eventTarget({ readyState: "complete", body });
  load("htmx-regions", {
    document,
    window: {
      getComputedStyle() { return { direction: "ltr" }; },
      requestAnimationFrame(callback) { restore = callback; },
    },
  });
  body.fire("htmx:beforeSwap", { detail: { target: container } });
  scroller.scrollLeft = 0;
  body.fire("htmx:afterSwap", { detail: { target: container } });
  assert.equal(scroller.scrollLeft, 0);
  restore();
  assert.equal(scroller.scrollLeft, 75);
  body.fire("htmx:beforeSwap", { detail: { target: null } });
  body.fire("htmx:afterSwap", { detail: { target: null } });
});

test("htmx regions preserve logical scroll positions across RTL browser modes", () => {
  for (const [mode, initial] of [["negative", -35], ["reverse", 35], ["default", 265]]) {
    const body = element();
    const scroller = element({ preserveScroll: "results" }, { scrollWidth: 400, clientWidth: 100, scrollLeft: initial });
    const container = element({}, {
      id: "items", matches() { return true; }, querySelectorAll() { return [scroller]; },
    });
    const document = eventTarget({
      readyState: "complete", body,
      createElement() {
        const outer = element({}, { dir: "", style: {}, appendChild() {}, remove() {} });
        if (mode === "default") outer.scrollLeft = 1;
        if (mode === "negative") {
          Object.defineProperty(outer, "scrollLeft", { get() { return 0; }, set() {} });
        }
        return outer;
      },
    });
    load("htmx-regions", { document, window: { getComputedStyle() { return { direction: "rtl" }; } } });
    body.fire("htmx:beforeSwap", { detail: { target: container } });
    scroller.scrollLeft = 0;
    body.fire("htmx:afterSwap", { detail: { target: container } });
    assert.equal(scroller.scrollLeft, initial, `${mode} RTL scroll position`);
  }
});

test("htmx regions offer htmx click fallback and distinguish timeout and swap failures", () => {
  const body = element();
  const target = element({ htmxErrorMessage: "Failed", htmxTimeoutMessage: "Timeout", htmxSwapErrorMessage: "Swap", htmxRetryLabel: "Retry" });
  target.insertBefore = (child) => target.children.unshift(child);
  target.querySelector = () => target.children.find((child) => child.dataset.htmxErrorState) || null;
  const calls = [];
  const window = { htmx: { trigger(source, name) { calls.push([source, name]); } } };
  const document = eventTarget({ readyState: "loading", body, createElement() { return element(); } });
  load("htmx-regions", { document, window, Event: class { constructor(type) { this.type = type; } } });
  assert.equal(body.listenerCount("htmx:beforeRequest"), 0);
  document.fire("DOMContentLoaded");
  body.fire("htmx:timeoutError", { detail: { target } });
  assert.equal(target.children[0].children[0].textContent, "Timeout");
  target.children[0].children[1].fire("click");
  assert.deepEqual(calls, [[target, "click"]]);
  body.fire("htmx:swapError", { detail: { target } });
  assert.equal(target.children[0].children[0].textContent, "Swap");
  body.fire("htmx:sendError", { detail: { target } });
  assert.equal(target.children[0].children[0].textContent, "Failed");
  document.fire("DOMContentLoaded");
  assert.equal(body.listenerCount("htmx:beforeRequest"), 1);
});

test("form actions enforce confirmation, prevent duplicate submits and track unsaved edits", () => {
  const trigger = element({}, { checked: false });
  const checkbox = element({ requiredWhenChecked: "enable", requiredMessage: "Confirm it" }, {
    checked: false, setCustomValidity(value) { this.validationMessage = value; },
  });
  checkbox.form = { elements: { enable: trigger } };
  const select = element({}, { value: "safe" });
  const selectCheckbox = element({ requiredWhenSelect: "#mode", requiredValue: "danger" }, {
    checked: false, setCustomValidity(value) { this.validationMessage = value; },
  });
  const source = element({}, { value: "a" });
  const target = element({ passwordMismatchMessage: "Mismatch" }, {
    value: "b", reported: 0,
    setCustomValidity(value) { this.validationMessage = value; },
    reportValidity() { this.reported++; },
    checkValidity() { return !this.validationMessage; },
  });
  const passwordForm = element({}, {
    querySelector(selector) { return selector.includes("source") ? source : target; },
  });
  const submitButton = element({}, { textContent: "Save", disabled: false });
  const submitForm = element({ submitLockLabel: "Saving" }, { querySelector() { return submitButton; } });
  const field = element({}, { tagName: "INPUT", type: "text", name: "name", value: "old" });
  const unsavedForm = element({}, { querySelectorAll() { return [field]; } });
  const focused = element({}, { selected: 0, select() { this.selected++; } });
  const body = element();
  const window = eventTarget({
    location: { href: "https://packmon.test/admin", origin: "https://packmon.test", pathname: "/admin", search: "" },
    confirm() { return false; },
  });
  const bySelector = {
    "[data-required-when-checked]": [checkbox],
    "[data-required-when-select]": [selectCheckbox],
    "[data-password-confirm-form]": [passwordForm],
    "[data-submit-lock]": [submitForm],
    "[data-unsaved-guard]": [unsavedForm],
    "[data-select-on-focus]": [focused],
  };
  const document = eventTarget({
    readyState: "complete", body,
    querySelectorAll(selector) { return bySelector[selector] || []; },
    querySelector(selector) {
      if (selector === "#mode") return select;
      if (selector.startsWith("[data-unsaved-guard]")) return unsavedForm.dataset.unsavedDirty === "true" ? unsavedForm : null;
      return null;
    },
  });
  load("form-actions", { document, window, navigator: {}, URL });
  assert.equal(checkbox.required, false);
  trigger.checked = true;
  trigger.fire("change");
  assert.equal(checkbox.validationMessage, "Confirm it");
  checkbox.checked = true;
  checkbox.fire("change");
  assert.equal(checkbox.validationMessage, "");
  trigger.checked = false;
  trigger.fire("change");
  assert.equal(checkbox.checked, false);
  select.value = "danger";
  select.fire("change");
  assert.equal(selectCheckbox.required, true);
  assert.equal(selectCheckbox.getAttribute("aria-required"), "true");
  assert.ok(selectCheckbox.validationMessage);
  select.value = "safe";
  select.fire("change");
  assert.equal(selectCheckbox.required, false);
  assert.equal(target.validationMessage, "Mismatch");
  let prevented = 0;
  passwordForm.fire("submit", { preventDefault() { prevented++; } });
  assert.equal(prevented, 1);
  source.value = "b";
  source.fire("input");
  assert.equal(target.validationMessage, "");
  submitForm.fire("submit");
  assert.equal(submitButton.disabled, true);
  assert.equal(submitButton.textContent, "Saving");
  submitForm.fire("submit");
  assert.equal(submitButton.dataset.originalText, "Save");

  field.value = "new";
  unsavedForm.fire("input");
  assert.equal(unsavedForm.dataset.unsavedDirty, "true");
  const beforeUnload = { type: "beforeunload", preventDefault() { prevented++; } };
  window.dispatchEvent(beforeUnload);
  assert.equal(beforeUnload.returnValue, "");
  const link = element({}, { href: "https://packmon.test/next", target: "" });
  link.closest = () => link;
  body.fire("click", { target: link, preventDefault() { prevented++; } });
  assert.equal(prevented, 3);
  unsavedForm.fire("submit");
  assert.equal(unsavedForm.dataset.unsavedDirty, "false");
  focused.fire("focus");
  assert.equal(focused.selected, 1);
});

test("form actions dismiss alerts, copy keys, update feed state and reveal matching fields", async () => {
  const body = element();
  const alert = element();
  const dismissButton = element();
  dismissButton.closest = (selector) => selector === "[data-alert-dismiss]" ? dismissButton : alert;
  const copy = element({ copyTarget: "#key", copyStatus: "#copy-status" });
  const key = element({}, { value: "secret", selected: false, focus() {}, select() { this.selected = true; } });
  const copyStatus = element();
  const feed = element({ feedSyncLabel: "Sync", feedSyncBusyLabel: "Queued", feedSyncRunningLabel: "Running", feedSyncFlashTarget: "#flash" }, {
    textContent: "Sync", disabled: false,
  });
  const flash = element();
  const reveal = element({ revealTarget: "#secret", revealValue: "yes" }, { value: "no" });
  const revealed = element();
  const document = eventTarget({
    readyState: "complete", body,
    querySelectorAll(selector) {
      if (selector === "[data-copy-target]") return [copy];
      if (selector === "[data-feed-sync-now]") return [feed];
      if (selector === "[data-reveal-target]") return [reveal];
      return [];
    },
    querySelector(selector) {
      return ({ "#key": key, "#copy-status": copyStatus, "#flash": flash, "#secret": revealed })[selector] || null;
    },
  });
  const writes = [];
  load("form-actions", {
    document,
    window: eventTarget({ location: { href: "https://packmon.test/admin" } }),
    navigator: { clipboard: { writeText(value) { writes.push(value); return Promise.resolve(); } } },
    URL,
  });
  body.fire("click", { target: dismissButton });
  assert.equal(alert.hidden, true);
  copy.fire("click");
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(writes, ["secret"]);
  assert.equal(copyStatus.textContent, "API key copied to clipboard.");
  assert.equal(key.selected, false);
  feed.fire("htmx:beforeRequest");
  assert.equal(feed.textContent, "Queued");
  feed.fire("htmx:afterRequest", { detail: { successful: true } });
  assert.equal(feed.textContent, "Running");
  feed.fire("htmx:responseError", { detail: { xhr: { responseText: "failed" } } });
  assert.equal(flash.innerHTML, "failed");
  assert.equal(feed.textContent, "Sync");
  assert.equal(revealed.classList.contains("hidden"), true);
  reveal.value = "yes";
  reveal.fire("change");
  assert.equal(revealed.classList.contains("hidden"), false);
});

test("form actions handle clipboard failures and missing targets without losing manual-copy access", async () => {
  const key = element({}, {
    value: "secret", focused: 0, selected: 0,
    focus() { this.focused++; if (this.focused === 1) throw new Error("options unsupported"); },
    select() { this.selected++; },
  });
  const status = element();
  const noTarget = element({ copyTarget: "#missing", copyStatus: "#status" });
  const denied = element({ copyTarget: "#key", copyStatus: "#status" });
  const noClipboard = element({ copyTarget: "#key", copyStatus: "#status" });
  const noStatus = element({ copyTarget: "#key" });
  const noSelector = element();
  const document = eventTarget({
    readyState: "complete", body: element(),
    querySelectorAll(selector) { return selector === "[data-copy-target]" ? [noTarget, denied, noClipboard, noStatus, noSelector] : []; },
    querySelector(selector) { return ({ "#key": key, "#status": status })[selector] || null; },
  });
  const navigator = { clipboard: { writeText() { return Promise.reject(new Error("denied")); } } };
  load("form-actions", { document, window: eventTarget({ location: { href: "https://packmon.test/" } }), navigator, URL });
  noTarget.fire("click");
  assert.equal(status.textContent, "Copy target is unavailable.");
  denied.fire("click");
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(status.textContent, "Copy failed. API key selected for manual copying.");
  assert.equal(key.focused, 2);
  assert.equal(key.selected, 1);
  navigator.clipboard = undefined;
  noClipboard.fire("click");
  assert.equal(status.textContent, "Clipboard unavailable. API key selected for manual copying.");
  assert.equal(key.selected, 2);
  noStatus.fire("click");
  assert.equal(key.selected, 3);
  assert.equal(noSelector.listenerCount("click"), 0);
});

test("form actions compare checkbox, radio and multi-select edits before blocking navigation", () => {
  const checked = element({}, { tagName: "INPUT", type: "checkbox", name: "enabled", checked: false });
  const radio = element({}, { tagName: "INPUT", type: "radio", name: "choice", checked: true });
  const select = element({}, {
    tagName: "SELECT", type: "select-multiple", name: "targets", multiple: true,
    options: [{ value: "a", selected: true }, { value: "b", selected: false }],
  });
  const form = element({}, { querySelectorAll() { return [checked, radio, select]; } });
  const body = element();
  const window = eventTarget({
    location: { href: "https://packmon.test/admin", origin: "https://packmon.test", pathname: "/admin", search: "" },
    confirm() { return true; },
  });
  const document = eventTarget({
    readyState: "loading", body,
    querySelectorAll(selector) { return selector === "[data-unsaved-guard]" ? [form] : []; },
    querySelector(selector) { return selector.startsWith("[data-unsaved-guard]") && form.dataset.unsavedDirty === "true" ? form : null; },
  });
  load("form-actions", { document, window, navigator: {}, URL });
  assert.equal(form.dataset.unsavedGuardInitial, undefined);
  document.fire("DOMContentLoaded");
  assert.equal(form.dataset.unsavedDirty, "false");
  checked.checked = true;
  form.fire("change");
  assert.equal(form.dataset.unsavedDirty, "true");
  checked.checked = false;
  form.fire("input");
  assert.equal(form.dataset.unsavedDirty, "false");
  select.options[1].selected = true;
  form.fire("change");
  assert.equal(form.dataset.unsavedDirty, "true");
  const events = [];
  const external = element({}, { href: "https://external.test/" });
  const samePageHash = element({}, { href: "https://packmon.test/admin#section" });
  const local = element({}, { href: "https://packmon.test/next" });
  for (const link of [external, samePageHash, local]) {
    link.closest = () => link;
    body.fire("click", { target: link, preventDefault() { events.push(link.href); } });
  }
  assert.deepEqual(events, []);
  window.confirm = () => false;
  body.fire("click", { target: local, preventDefault() { events.push(local.href); } });
  assert.deepEqual(events, ["https://packmon.test/next"]);
  form.fire("submit");
  assert.equal(form.dataset.unsavedDirty, "false");
  document.fire("DOMContentLoaded");
  assert.equal(body.listenerCount("click"), 2);
});

test("form actions leave incomplete controls inert and register global handlers only once", () => {
  const ready = (key) => element({ [key]: "true" });
  const body = element();
  const bySelector = {
    "[data-required-when-checked]": [ready("requiredWhenReady"), element({ requiredWhenChecked: "missing" })],
    "[data-required-when-select]": [ready("requiredWhenSelectReady"), element({ requiredWhenSelect: "#missing" })],
    "[data-password-confirm-form]": [ready("passwordConfirmReady"), element()],
    "[data-submit-lock]": [ready("submitLockReady"), element()],
    "[data-unsaved-guard]": [ready("unsavedGuardReady")],
    "[data-select-on-focus]": [ready("selectOnFocusReady")],
    "[data-copy-target]": [ready("copyReady"), element()],
    "[data-feed-sync-now]": [ready("feedSyncReady")],
    "[data-reveal-target]": [ready("revealReady"), element({ revealTarget: "#missing" })],
  };
  const document = eventTarget({
    readyState: "complete", body,
    querySelectorAll(selector) { return bySelector[selector] || []; },
    querySelector() { return null; },
  });
  const globals = { document, window: eventTarget({ location: { href: "https://packmon.test/" } }), navigator: {}, URL };
  load("form-actions", globals);
  const clickHandlers = body.listenerCount("click");
  load("form-actions", globals);
  assert.equal(body.listenerCount("click"), clickHandlers);
  body.fire("click", { target: null });
  body.fire("click", { target: {} });
  body.fire("click", { target: { closest() { return null; } } });
  const button = element();
  button.closest = (selector) => selector === "[data-alert-dismiss]" ? button : null;
  body.fire("click", { target: { closest() { return button; } } });
  assert.equal(bySelector["[data-copy-target]"][1].listenerCount("click"), 0);
});
