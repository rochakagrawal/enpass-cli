// Pure helpers + self-contained page injection for the Enpass agent-login
// extension. This file is imported by the MV3 service worker and tested with
// Node against fake DOM objects. No secret is logged or returned.

export function originFromUrl(raw) {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    if (u.protocol === "http:") {
      const h = u.hostname.toLowerCase();
      if (h !== "localhost" && h !== "127.0.0.1" && h !== "[::1]" && h !== "::1") return null;
    }
    return u.origin;
  } catch (_) {
    return null;
  }
}

export function validateFillMessage(msg) {
  if (!msg || typeof msg !== "object") return { ok: false, reason: "invalid_message" };
  if (msg.version !== 1 || msg.type !== "enpass_fill") return { ok: false, reason: "invalid_protocol" };
  if (typeof msg.request_id !== "string" || !msg.request_id) return { ok: false, reason: "missing_request_id" };
  if (typeof msg.origin !== "string" || originFromUrl(msg.origin) !== msg.origin) return { ok: false, reason: "invalid_origin" };
  if (typeof msg.username_field !== "string" || !msg.username_field) return { ok: false, reason: "missing_username_field" };
  if (typeof msg.password_field !== "string" || !msg.password_field) return { ok: false, reason: "missing_password_field" };
  if (typeof msg.password !== "string" || !msg.password) return { ok: false, reason: "missing_password" };
  if (typeof msg.username !== "string") return { ok: false, reason: "missing_username" };
  if (typeof msg.fill_username !== "boolean") return { ok: false, reason: "missing_fill_username" };
  return { ok: true, reason: "" };
}

export function extensionResponse(requestId, ok, status) {
  return {
    version: 1,
    type: "enpass_fill_response",
    request_id: typeof requestId === "string" ? requestId : "",
    ok: !!ok,
    status: ok ? "filled" : (typeof status === "string" && status ? status : "error"),
  };
}

// Self-contained function passed to chrome.scripting.executeScript. It must
// not reference module-scope helpers because Chrome serializes its source.
export function injectLoginFields(args) {
  function decodeB64Utf8(value) {
    const bin = atob(value);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8").decode(bytes);
  }
  function visible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden") return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }
  function setNativeValue(el, value) {
    const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    if (desc && typeof desc.set === "function") {
      desc.set.call(el, value);
    } else {
      el.value = value;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }
  try {
    if (window.top !== window) return { ok: false, status: "not_top_level" };
    if (window.location.origin !== args.origin) return { ok: false, status: "origin_mismatch" };
    const passwords = Array.from(document.querySelectorAll('input[type="password"]')).filter(visible);
    if (passwords.length === 0) return { ok: false, status: "login_fields_not_found" };
    const passwordEl = passwords[0];
    const scope = passwordEl.form || document;
    const candidates = Array.from(scope.querySelectorAll('input')).filter(visible);
    let usernameEl = candidates.find((el) => el !== passwordEl && !el.disabled &&
      (el.type === "email" || el.type === "text" || el.type === "tel" ||
       /user|email|login/i.test(el.name || "") || (el.autocomplete || "").toLowerCase() === "username"));
    if (!usernameEl) {
      const idx = candidates.indexOf(passwordEl);
      if (idx > 0 && candidates[idx - 1].type !== "password" && candidates[idx - 1].type !== "hidden") {
        usernameEl = candidates[idx - 1];
      }
    }
    if (!usernameEl) return { ok: false, status: "login_fields_not_found" };
    if (args.fill_username) {
      const user = decodeB64Utf8(args.username_b64);
      if (!user) return { ok: false, status: "login_fields_not_found" };
      setNativeValue(usernameEl, user);
    }
    const pass = decodeB64Utf8(args.password_b64);
    if (!pass) return { ok: false, status: "login_fields_not_found" };
    setNativeValue(passwordEl, pass);
    return { ok: true, status: "filled" };
  } catch (_) {
    return { ok: false, status: "error" };
  }
}
