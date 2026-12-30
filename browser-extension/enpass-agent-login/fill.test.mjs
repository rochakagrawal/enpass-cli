import assert from "node:assert/strict";
import { extensionResponse, injectLoginFields, originFromUrl, sanitizeResultURL, validateFillMessage } from "./fill.js";

assert.equal(originFromUrl("https://example.com/login?q=1"), "https://example.com");
assert.equal(originFromUrl("http://127.0.0.1:8080/login"), "http://127.0.0.1:8080");
assert.equal(originFromUrl("http://example.com/login"), null);
assert.equal(originFromUrl("chrome://settings"), null);
assert.equal(originFromUrl("javascript:alert(1)"), null);
assert.equal(sanitizeResultURL("https://example.com/home?token=secret#frag"), "https://example.com/home");

const good = {
  version: 1, type: "enpass_fill", request_id: "req-1", origin: "https://example.com",
  username_field: "username", password_field: "password",
  username: Buffer.from("dummy-user").toString("base64"),
  password: Buffer.from("dummy-pass").toString("base64"),
  fill_username: true, submit: true,
};
assert.equal(validateFillMessage(good).ok, true);
assert.equal(validateFillMessage({ ...good, origin: "https://evil.example" }).ok, true);
assert.equal(validateFillMessage({ ...good, origin: "https://example.com/" }).ok, false);
assert.equal(validateFillMessage({ ...good, password: "" }).ok, false);
assert.equal(validateFillMessage({ ...good, version: 2 }).ok, false);
assert.equal(validateFillMessage({ ...good, submit: undefined }).ok, false);
assert.equal(validateFillMessage({ ...good, fill_field: "other" }).ok, false);
assert.equal(validateFillMessage({ ...good, fill_field: "password", target_field: "new-password" }).ok, true);
assert.equal(validateFillMessage({ ...good, password: "", fill_field: "username", target_field: "email" }).ok, true);
assert.equal(validateFillMessage({ ...good, password: "" }).ok, false);
assert.deepEqual(extensionResponse("req-1", false, "origin_mismatch"), {
  version: 1, type: "enpass_fill_response", request_id: "req-1", ok: false, status: "origin_mismatch", filled: false, submitted: false,
});
assert.equal(
  extensionResponse("req-1", true, "submitted", { filled: true, submitted: true, result_url: "https://example.com/in?q=secret" }).result_url,
  "https://example.com/in",
);

function FakeInput(type, name, attrs = {}) {
  this.type = type;
  this.name = name || "";
  this.id = attrs.id || "";
  this.disabled = false;
  this.readOnly = false;
  this.autocomplete = attrs.autocomplete || "";
  this.placeholder = attrs.placeholder || "";
  this.value = "";
  this.events = [];
  this.form = null;
  this._rect = { width: 120, height: 24 };
}
FakeInput.prototype.getBoundingClientRect = function () { return this._rect; };
FakeInput.prototype.dispatchEvent = function (ev) { this.events.push(ev.type); };
FakeInput.prototype.getAttribute = function (name) { return name === "type" ? this.type : null; };

function FakeButton(attrs = {}) {
  this.type = attrs.type || "submit";
  this.id = attrs.id || "";
  this.name = attrs.name || "";
  this.textContent = attrs.text || "";
  this.value = attrs.value || "";
  this.disabled = false;
  this.clicks = 0;
  this._rect = { width: 80, height: 24 };
  this._attrs = attrs;
}
FakeButton.prototype.getBoundingClientRect = function () { return this._rect; };
FakeButton.prototype.getAttribute = function (name) { return this._attrs[name] || (name === "type" ? this.type : null); };
FakeButton.prototype.click = function () { this.clicks++; };

function FakeForm(inputs, buttons) {
  this.inputs = inputs;
  this.buttons = buttons || [];
  this.requestSubmitCalls = [];
  this.submitCalls = 0;
  this.requestSubmit = function (button) { this.requestSubmitCalls.push(button || null); };
  this.submit = function () { this.submitCalls++; };
  this.querySelectorAll = (selector) => selector === "input" ? this.inputs : this.buttons;
  for (const input of inputs) input.form = this;
}

globalThis.HTMLInputElement = FakeInput;
globalThis.Event = class Event { constructor(type, opts) { this.type = type; this.bubbles = !!(opts && opts.bubbles); } };
globalThis.atob = (s) => Buffer.from(s, "base64").toString("binary");
globalThis.TextDecoder = globalThis.TextDecoder || (await import("node:util")).TextDecoder;

function setupPage({ url, top = true, inputs, form = null, iframes = [], marked = [], textEls = [], buttons = [] }) {
  const doc = {
    title: "Dummy Login",
    querySelectorAll(selector) {
      if (selector.includes('type="password"')) return inputs.filter((i) => i.type === "password");
      if (selector === 'input, textarea, select' || selector === "input") return inputs;
      if (selector === "iframe") return iframes;
      if (selector.includes("data-sitekey")) return marked;
      if (selector.includes("button") || selector.includes(" h1")) return [...buttons, ...textEls];
      return [];
    },
  };
  if (form) {
    form.inputs = inputs;
    if (buttons.length && form.buttons.length === 0) form.buttons = buttons;
    for (const input of inputs) input.form = form;
    form.querySelectorAll = (selector) => {
      if (selector === "input") return inputs;
      if (selector.includes("button")) return buttons;
      return [];
    };
  }
  globalThis.document = doc;
  const win = {
    getComputedStyle: () => ({ display: "block", visibility: "visible" }),
    location: new URL(url),
  };
  win.top = top ? win : {};
  globalThis.window = win;
}

function makeLoginForm() {
  const inputs = [new FakeInput("email", "username"), new FakeInput("password", "password")];
  const buttons = [new FakeButton({ type: "submit", text: "Sign in" })];
  const form = new FakeForm(inputs, buttons);
  return { inputs, buttons, form };
}

// 1) Default full login: fill + submit via form.requestSubmit(button).
{
  const { inputs, buttons, form } = makeLoginForm();
  setupPage({ url: "https://example.com/login?token=page-secret", inputs, form, buttons });
  const result = injectLoginFields({
    origin: "https://example.com",
    username_b64: good.username,
    password_b64: good.password,
    username_field: "username",
    password_field: "password",
    fill_username: true,
    submit: true,
  });
  assert.equal(result.ok, true);
  assert.equal(result.status, "submitted");
  assert.equal(result.filled, true);
  assert.equal(result.submitted, true);
  assert.equal(result.result_url, "https://example.com/login");
  assert.equal(form.requestSubmitCalls.length, 1);
  assert.equal(form.requestSubmitCalls[0], buttons[0]);
  assert.equal(inputs[0].value, "dummy-user");
  assert.equal(inputs[1].value, "dummy-pass");
  assert.deepEqual(inputs[0].events, ["input", "change"]);
  assert.deepEqual(inputs[1].events, ["input", "change"]);
}

// 2) Explicit fill-only: fills but never submits.
{
  const { inputs, buttons, form } = makeLoginForm();
  setupPage({ url: "https://example.com/login", inputs, form, buttons });
  const result = injectLoginFields({
    origin: "https://example.com",
    username_b64: good.username,
    password_b64: good.password,
    username_field: "username",
    password_field: "password",
    fill_username: true,
    submit: false,
  });
  assert.deepEqual(result, {
    ok: true, status: "filled", filled: true, submitted: false,
    result_url: "https://example.com/login", result_title: "Dummy Login",
  });
  assert.equal(form.requestSubmitCalls.length, 0);
  assert.equal(form.submitCalls, 0);
  assert.equal(buttons[0].clicks, 0);
}

// 3) Captcha/MFA challenge detected before submit: never submit.
{
  const { inputs, buttons, form } = makeLoginForm();
  setupPage({ url: "https://example.com/login", inputs, form, buttons, textEls: [{
    textContent: "Verify you are human with reCAPTCHA", getBoundingClientRect: () => ({ width: 100, height: 20 }),
  }] });
  globalThis.document.querySelectorAll = ((orig) => (selector) => {
    if (selector.includes("data-sitekey")) return [{ getBoundingClientRect: () => ({ width: 10, height: 10 }) }];
    return orig(selector);
  })(globalThis.document.querySelectorAll);
  const result = injectLoginFields({
    origin: "https://example.com",
    username_b64: good.username,
    password_b64: good.password,
    username_field: "username",
    password_field: "password",
    fill_username: true,
    submit: true,
  });
  assert.equal(result.ok, false);
  assert.equal(result.status, "challenge_detected");
  assert.equal(result.filled, true);
  assert.equal(result.submitted, false);
  assert.equal(form.requestSubmitCalls.length, 0);
  assert.equal(form.submitCalls, 0);
}

// 4) Missing login fields: no fill, no submit.
{
  const inputs = [new FakeInput("text", "search")];
  const form = new FakeForm(inputs, [new FakeButton({ type: "submit", text: "Search" })]);
  setupPage({ url: "https://example.com/", inputs, form, buttons: form.buttons });
  const result = injectLoginFields({
    origin: "https://example.com",
    username_b64: good.username,
    password_b64: good.password,
    username_field: "username",
    password_field: "password",
    fill_username: true,
    submit: true,
  });
  assert.equal(result.ok, false);
  assert.equal(result.status, "login_fields_not_found");
  assert.equal(form.requestSubmitCalls.length, 0);
}

// 5) Wrong active-tab origin rejected before touching any field or submitting.
{
  const { inputs, form, buttons } = makeLoginForm();
  setupPage({ url: "https://evil.example/login", inputs, form, buttons });
  const result = injectLoginFields({
    origin: "https://example.com",
    username_b64: good.username,
    password_b64: good.password,
    username_field: "username",
    password_field: "password",
    fill_username: true,
    submit: true,
  });
  assert.deepEqual(result, { ok: false, status: "origin_mismatch", filled: false, submitted: false });
  assert.equal(inputs[0].value, "");
  assert.equal(inputs[1].value, "");
  assert.equal(form.requestSubmitCalls.length, 0);
}

// 6) Iframe/non-top document is rejected.
{
  const { inputs, form, buttons } = makeLoginForm();
  setupPage({ url: "https://example.com/login", top: false, inputs, form, buttons });
  const result = injectLoginFields({
    origin: "https://example.com",
    username_b64: good.username,
    password_b64: good.password,
    username_field: "username",
    password_field: "password",
    fill_username: true,
    submit: true,
  });
  assert.deepEqual(result, { ok: false, status: "not_top_level", filled: false, submitted: false });
}

// 7) Common SPA case: button type=button "Sign in" click handler.
{
  const inputs = [new FakeInput("text", "user"), new FakeInput("password", "pass")];
  const buttons = [new FakeButton({ type: "button", text: "Sign in" })];
  const form = new FakeForm(inputs, buttons);
  setupPage({ url: "https://example.com/login", inputs, form, buttons });
  const result = injectLoginFields({
    origin: "https://example.com",
    username_b64: good.username,
    password_b64: good.password,
    username_field: "username",
    password_field: "password",
    fill_username: true,
    submit: true,
  });
  assert.equal(result.ok, true);
  assert.equal(result.status, "submitted");
  assert.equal(buttons[0].clicks, 1);
  assert.equal(form.requestSubmitCalls.length, 0);
}

// 8) Page-field fill: one credential into a specified target field, no submit by default (explicit false).
{
  const inputs = [new FakeInput("text", "email"), new FakeInput("password", "password")];
  const buttons = [new FakeButton({ type: "submit", text: "Sign in" })];
  const form = new FakeForm(inputs, buttons);
  setupPage({ url: "https://example.com/login", inputs, form, buttons });
  const result = injectLoginFields({
    origin: "https://example.com",
    username_b64: good.username,
    password_b64: "",
    username_field: "username",
    password_field: "password",
    fill_username: true,
    fill_field: "username",
    target_field: "email",
    submit: false,
  });
  assert.equal(result.ok, true);
  assert.equal(result.status, "filled");
  assert.equal(inputs[0].value, "dummy-user");
  assert.equal(inputs[1].value, "");
  assert.equal(form.requestSubmitCalls.length, 0);
}

console.log("extension fill logic tests passed");
