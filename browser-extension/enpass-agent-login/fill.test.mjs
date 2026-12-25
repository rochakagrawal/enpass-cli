import assert from "node:assert/strict";
import { extensionResponse, injectLoginFields, originFromUrl, validateFillMessage } from "./fill.js";

assert.equal(originFromUrl("https://example.com/login?q=1"), "https://example.com");
assert.equal(originFromUrl("http://127.0.0.1:8080/login"), "http://127.0.0.1:8080");
assert.equal(originFromUrl("http://example.com/login"), null);
assert.equal(originFromUrl("chrome://settings"), null);
assert.equal(originFromUrl("javascript:alert(1)"), null);

const good = {
  version: 1, type: "enpass_fill", request_id: "req-1", origin: "https://example.com",
  username_field: "username", password_field: "password",
  username: Buffer.from("dummy-user").toString("base64"),
  password: Buffer.from("dummy-pass").toString("base64"),
  fill_username: true,
};
assert.equal(validateFillMessage(good).ok, true);
assert.equal(validateFillMessage({ ...good, origin: "https://evil.example" }).ok, true);
assert.equal(validateFillMessage({ ...good, origin: "https://example.com/" }).ok, false);
assert.equal(validateFillMessage({ ...good, password: "" }).ok, false);
assert.equal(validateFillMessage({ ...good, version: 2 }).ok, false);
assert.deepEqual(extensionResponse("req-1", false, "origin_mismatch"), {
  version: 1, type: "enpass_fill_response", request_id: "req-1", ok: false, status: "origin_mismatch",
});

function FakeInput(type, name, attrs = {}) {
  this.type = type;
  this.name = name || "";
  this.disabled = false;
  this.readOnly = false;
  this.autocomplete = attrs.autocomplete || "";
  this.value = "";
  this.events = [];
  this._rect = { width: 120, height: 24 };
}
FakeInput.prototype.getBoundingClientRect = function () { return this._rect; };
FakeInput.prototype.dispatchEvent = function (ev) { this.events.push(ev.type); };

globalThis.HTMLInputElement = FakeInput;
globalThis.Event = class Event { constructor(type, opts) { this.type = type; this.bubbles = !!(opts && opts.bubbles); } };
globalThis.atob = (s) => Buffer.from(s, "base64").toString("binary");
globalThis.TextDecoder = globalThis.TextDecoder || (await import("node:util")).TextDecoder;

function setupPage({ url, top = true, inputs, form = null }) {
  const allInputs = inputs;
  const document = {
    querySelectorAll(selector) {
      if (selector.includes('type="password"')) return allInputs.filter((i) => i.type === "password");
      return allInputs;
    },
  };
  for (const input of allInputs) input.form = form;
  if (form) {
    form.querySelectorAll = (selector) => selector === "input" ? allInputs : [];
  }
  globalThis.document = document;
  const win = {
    getComputedStyle: () => ({ display: "block", visibility: "visible" }),
    location: new URL(url),
  };
  win.top = top ? win : {};
  globalThis.window = win;
}

setupPage({
  url: "https://example.com/login",
  inputs: [new FakeInput("text", "username"), new FakeInput("password", "password")],
});
let result = injectLoginFields({
  origin: "https://example.com",
  username_b64: good.username,
  password_b64: good.password,
  fill_username: true,
});
assert.deepEqual(result, { ok: true, status: "filled" });
assert.equal(globalThis.document.querySelectorAll("input")[0].value, "dummy-user");
assert.equal(globalThis.document.querySelectorAll("input")[1].value, "dummy-pass");
assert.deepEqual(globalThis.document.querySelectorAll("input")[0].events, ["input", "change"]);
assert.deepEqual(globalThis.document.querySelectorAll("input")[1].events, ["input", "change"]);

// Wrong active-tab origin is rejected before touching any field.
setupPage({
  url: "https://evil.example/login",
  inputs: [new FakeInput("text", "username"), new FakeInput("password", "password")],
});
result = injectLoginFields({ origin: "https://example.com", username_b64: good.username, password_b64: good.password, fill_username: true });
assert.deepEqual(result, { ok: false, status: "origin_mismatch" });
assert.equal(globalThis.document.querySelectorAll("input")[0].value, "");
assert.equal(globalThis.document.querySelectorAll("input")[1].value, "");

// Iframe/non-top document is rejected.
setupPage({
  url: "https://example.com/login",
  top: false,
  inputs: [new FakeInput("text", "username"), new FakeInput("password", "password")],
});
result = injectLoginFields({ origin: "https://example.com", username_b64: good.username, password_b64: good.password, fill_username: true });
assert.deepEqual(result, { ok: false, status: "not_top_level" });

// Missing login fields fail closed.
setupPage({ url: "https://example.com/", inputs: [new FakeInput("text", "search")] });
result = injectLoginFields({ origin: "https://example.com", username_b64: good.username, password_b64: good.password, fill_username: true });
assert.deepEqual(result, { ok: false, status: "login_fields_not_found" });

console.log("extension fill logic tests passed");
