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

export function sanitizeResultURL(raw) {
  try {
    const u = new URL(String(raw || ""));
    if (u.protocol !== "https:" && u.protocol !== "http:") return "";
    if (u.username || u.password) return "";
    const path = u.pathname && u.pathname !== "" ? u.pathname : "/";
    return (u.protocol + "//" + u.host + path).slice(0, 384);
  } catch (_) {
    return "";
  }
}

export function sanitizeResultTitle(raw) {
  return String(raw || "")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 120);
}

export function validateFillMessage(msg) {
  if (!msg || typeof msg !== "object") return { ok: false, reason: "invalid_message" };
  if (msg.version !== 1 || msg.type !== "enpass_fill") return { ok: false, reason: "invalid_protocol" };
  if (typeof msg.request_id !== "string" || !msg.request_id) return { ok: false, reason: "missing_request_id" };
  if (typeof msg.origin !== "string" || originFromUrl(msg.origin) !== msg.origin) return { ok: false, reason: "invalid_origin" };
  if (typeof msg.username_field !== "string" || !msg.username_field) return { ok: false, reason: "missing_username_field" };
  if (typeof msg.password_field !== "string" || !msg.password_field) return { ok: false, reason: "missing_password_field" };
  if (typeof msg.fill_username !== "boolean") return { ok: false, reason: "missing_fill_username" };
  if (typeof msg.submit !== "boolean") return { ok: false, reason: "missing_submit" };
  const fillField = typeof msg.fill_field === "string" ? msg.fill_field : "";
  if (fillField && fillField !== msg.username_field && fillField !== msg.password_field) {
    return { ok: false, reason: "invalid_fill_field" };
  }
  const targetField = typeof msg.target_field === "string" ? msg.target_field : "";
  if (targetField && (!fillField || targetField.length > 64)) {
    return { ok: false, reason: "invalid_target_field" };
  }
  const needsPassword = !fillField || fillField === msg.password_field;
  const needsUsername = !fillField || fillField === msg.username_field;
  if (typeof msg.password !== "string" || (needsPassword && !msg.password)) {
    return { ok: false, reason: "missing_password" };
  }
  if (typeof msg.username !== "string" || (needsUsername && msg.fill_username && !msg.username)) {
    return { ok: false, reason: "missing_username" };
  }
  return { ok: true, reason: "" };
}

export function extensionResponse(requestId, ok, status, meta = {}) {
  const out = {
    version: 1,
    type: "enpass_fill_response",
    request_id: typeof requestId === "string" ? requestId : "",
    ok: !!ok,
    status: ok ? String(status || "filled") : (typeof status === "string" && status ? status : "error"),
    filled: meta.filled === true,
    submitted: meta.submitted === true,
  };
  if (typeof meta.fill_mode === "string" && meta.fill_mode) out.fill_mode = meta.fill_mode;
  if (typeof meta.result_url === "string" && meta.result_url) out.result_url = sanitizeResultURL(meta.result_url);
  if (typeof meta.result_title === "string" && meta.result_title) out.result_title = sanitizeResultTitle(meta.result_title);
  return out;
}

// Self-contained function passed to chrome.scripting.executeScript. It must
// not reference module-scope helpers because Chrome serializes its source.
export function injectLoginFields(args) {
  function decodeB64Utf8(value) {
    const bin = atob(value || "");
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
  function currentHref() {
    try {
      return String((window.location && window.location.href) || window.location || "");
    } catch (_) {
      return "";
    }
  }
  function sanitizeURL(raw) {
    try {
      const u = new URL(String(raw || ""));
      if (u.protocol !== "https:" && u.protocol !== "http:") return "";
      if (u.username || u.password) return "";
      const path = u.pathname && u.pathname !== "" ? u.pathname : "/";
      return (u.protocol + "//" + u.host + path).slice(0, 384);
    } catch (_) {
      return "";
    }
  }
  function currentTitle() {
    try {
      return String(document.title || "").replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim().slice(0, 120);
    } catch (_) {
      return "";
    }
  }
  function meta() {
    return { result_url: sanitizeURL(currentHref()), result_title: currentTitle() };
  }
  function allVisible(selector) {
    try {
      return Array.from(document.querySelectorAll(selector)).filter(visible);
    } catch (_) {
      return [];
    }
  }
  function elDescriptor(el) {
    return ((el.name || "") + " " + (el.id || "") + " " + (el.autocomplete || "") + " " + (el.placeholder || "")).toLowerCase();
  }
  function challengeDetected(usernameEl, passwordEl) {
    try {
      const fields = Array.from(document.querySelectorAll('input, textarea, select')).filter(visible);
      for (const el of fields) {
        if (el === usernameEl || el === passwordEl) continue;
        const t = elDescriptor(el);
        if (/(captcha|recaptcha|hcaptcha|turnstile|\botp\b|one[-_ ]?time|\btotp\b|\bmfa\b|\b2fa\b|two[-_ ]?factor|verification[-_ ]?code|sms[-_ ]?code|auth[-_ ]?code)/.test(t)) {
          return true;
        }
      }
      const frames = Array.from(document.querySelectorAll('iframe')).filter(visible);
      for (const f of frames) {
        const src = String((f.src || "") + " " + (f.title || ""));
        if (/(recaptcha|hcaptcha|turnstile|captcha|challenges\.cloudflare\.com)/i.test(src)) return true;
      }
      const marked = allVisible('[data-sitekey], .g-recaptcha, .h-captcha, .cf-turnstile, [id*="captcha"], [class*="captcha"]');
      if (marked.length > 0) return true;
      const textEls = allVisible("button, h1, h2, h3, label, legend, p, div");
      for (const el of textEls) {
        const text = String(el.textContent || "").toLowerCase();
        if (text.length > 0 && text.length < 180 &&
          /(captcha|verify you are human|two-factor authentication|2-factor authentication|enter verification code|authenticator code|one-time code)/.test(text)) {
          return true;
        }
      }
    } catch (_) {
      /* heuristic failure should not block safe fill-only; submit code rechecks */
    }
    return false;
  }
  function findInputByTarget(targetField) {
    const inputs = allVisible('input');
    for (const el of inputs) {
      if (el.name === targetField || el.id === targetField) {
        const t = String(el.type || "").toLowerCase();
        if (t === "hidden" || t === "submit" || t === "button" || t === "checkbox" || t === "radio" || t === "file") continue;
        return el;
      }
    }
    return null;
  }
  function findUsernameInput(scope, passwordEl) {
    let inputs = [];
    try {
      inputs = Array.from(scope.querySelectorAll('input')).filter(visible);
    } catch (_) {
      inputs = [];
    }
    const candidates = inputs.filter((el) => el !== passwordEl && !el.disabled &&
      String(el.type || "").toLowerCase() !== "hidden" &&
      String(el.type || "").toLowerCase() !== "password" &&
      String(el.type || "").toLowerCase() !== "submit" &&
      String(el.type || "").toLowerCase() !== "button" &&
      (el.type === "email" || el.type === "text" || el.type === "tel" ||
        /user|email|login/i.test(el.name || "") ||
        (el.autocomplete || "").toLowerCase() === "username"));
    if (candidates.length > 0) return candidates[0];
    if (passwordEl) {
      const idx = inputs.indexOf(passwordEl);
      if (idx > 0) {
        const prev = inputs[idx - 1];
        const t = String(prev.type || "").toLowerCase();
        if (t !== "password" && t !== "hidden" && t !== "submit" && t !== "button") return prev;
      }
    }
    return null;
  }
  function looksLikeLoginButton(btn) {
    const text = String((btn.id || "") + " " + (btn.name || "") + " " + (btn.textContent || "") + " " +
      (btn.value || "") + " " + (btn.getAttribute && btn.getAttribute("aria-label") || "")).toLowerCase();
    return /(sign\s*in|log\s*in|login|submit|continue|next)/.test(text);
  }
  function buttonType(btn) {
    const raw = btn.getAttribute && btn.getAttribute("type");
    const t = String(raw || btn.type || "submit").toLowerCase();
    return t;
  }
  try {
    if (window.top !== window) return { ok: false, status: "not_top_level", filled: false, submitted: false };
    if (window.location.origin !== args.origin) return { ok: false, status: "origin_mismatch", filled: false, submitted: false };

    const fillField = typeof args.fill_field === "string" ? args.fill_field : "";
    const targetField = typeof args.target_field === "string" ? args.target_field : "";
    const role = fillField === "" ? "both" : (fillField === args.username_field ? "username" : (fillField === args.password_field ? "password" : ""));

    const passwords = allVisible('input[type="password"]');
    const passwordElBase = passwords.length > 0 ? passwords[0] : null;
    let scope = passwordElBase && passwordElBase.form ? passwordElBase.form : document;
    let usernameEl = null;
    let passwordEl = null;
    let targetBySelector = null;
    if (targetField) {
      targetBySelector = findInputByTarget(targetField);
      if (!targetBySelector) return { ok: false, status: "login_fields_not_found", filled: false, submitted: false };
      if (targetBySelector.form) scope = targetBySelector.form;
    }
    if (role === "username") {
      usernameEl = targetBySelector || findUsernameInput(scope, passwordElBase);
      if (!usernameEl) return { ok: false, status: "login_fields_not_found", filled: false, submitted: false };
    } else if (role === "password") {
      passwordEl = targetBySelector || passwordElBase;
      if (!passwordEl) return { ok: false, status: "login_fields_not_found", filled: false, submitted: false };
    } else if (role === "both") {
      if (!passwordElBase) return { ok: false, status: "login_fields_not_found", filled: false, submitted: false };
      passwordEl = passwordElBase;
      usernameEl = findUsernameInput(scope, passwordEl);
      if (!usernameEl) return { ok: false, status: "login_fields_not_found", filled: false, submitted: false };
    } else {
      return { ok: false, status: "login_fields_not_found", filled: false, submitted: false };
    }

    if (role === "username" || role === "both") {
      const user = decodeB64Utf8(args.username_b64);
      if (!user) return { ok: false, status: "login_fields_not_found", filled: false, submitted: false };
      if (role === "both" ? args.fill_username : true) setNativeValue(usernameEl, user);
    }
    if (role === "password" || role === "both") {
      const pass = decodeB64Utf8(args.password_b64);
      if (!pass) return { ok: false, status: "login_fields_not_found", filled: false, submitted: false };
      setNativeValue(passwordEl, pass);
    }

    if (!args.submit) {
      return Object.assign({ ok: true, status: "filled", filled: true, submitted: false }, meta());
    }

    // Never submit if a captcha/MFA challenge is already present.
    if (challengeDetected(usernameEl, passwordEl)) {
      return Object.assign({ ok: false, status: "challenge_detected", filled: true, submitted: false }, meta());
    }

    const form = (passwordEl && passwordEl.form) || (usernameEl && usernameEl.form) || null;
    const searchRoot = form || document;
    let buttons = [];
    try {
      buttons = Array.from(searchRoot.querySelectorAll('button, input[type="submit"], input[type="image"]')).filter(visible);
    } catch (_) {
      buttons = [];
    }
    if (buttons.length === 0 && form) {
      try {
        buttons = Array.from(document.querySelectorAll('button, input[type="submit"], input[type="image"]')).filter(visible);
      } catch (_) {
        buttons = [];
      }
    }
    const explicit = buttons.find((b) => {
      const t = buttonType(b);
      return t === "submit" || t === "image";
    });
    const jsButton = buttons.find((b) => buttonType(b) === "button" && looksLikeLoginButton(b));
    const chosen = explicit || jsButton;
    let submitted = false;
    if (form) {
      if (explicit && typeof form.requestSubmit === "function") {
        form.requestSubmit(explicit);
        submitted = true;
      } else if (chosen && typeof chosen.click === "function") {
        chosen.click();
        submitted = true;
      } else if (!chosen && typeof form.requestSubmit === "function") {
        form.requestSubmit();
        submitted = true;
      } else if (!chosen && typeof form.submit === "function") {
        form.submit();
        submitted = true;
      } else if (typeof form.requestSubmit === "function") {
        form.requestSubmit();
        submitted = true;
      }
    } else if (chosen && typeof chosen.click === "function") {
      chosen.click();
      submitted = true;
    }
    if (!submitted) {
      // Enter-key fallback only in the unambiguous single-credential path
      // with no challenge detected and no submit control found.
      const target = passwordEl || usernameEl;
      if (target && typeof target.dispatchEvent === "function" && typeof KeyboardEvent === "function") {
        for (const type of ["keydown", "keypress", "keyup"]) {
          target.dispatchEvent(new KeyboardEvent(type, { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true }));
        }
        submitted = true;
      }
    }
    if (!submitted) {
      return Object.assign({ ok: false, status: "submit_unavailable", filled: true, submitted: false }, meta());
    }
    return Object.assign({ ok: true, status: "submitted", filled: true, submitted: true }, meta());
  } catch (_) {
    return { ok: false, status: "error", filled: false, submitted: false };
  }
}
