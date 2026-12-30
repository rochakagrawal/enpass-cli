import {
  extensionResponse,
  injectLoginFields,
  originFromUrl,
  sanitizeResultTitle,
  sanitizeResultURL,
  validateFillMessage,
} from "./fill.js";

const NATIVE_HOST = "app.getquantumready.enpass_login_bridge";
let port = null;

async function waitForTabMetadata(tabId, fallbackUrl, fallbackTitle) {
  let resultURL = sanitizeResultURL(fallbackUrl || "");
  let resultTitle = sanitizeResultTitle(fallbackTitle || "");
  try {
    for (let i = 0; i < 6; i++) {
      const current = await chrome.tabs.get(tabId);
      if (current) {
        const tabURL = sanitizeResultURL(current.url || "");
        const tabTitle = sanitizeResultTitle(current.title || "");
        if (tabURL) resultURL = tabURL;
        if (tabTitle) resultTitle = tabTitle;
        if (i > 0 && current.status === "complete") break;
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  } catch (_) {
    /* fall back to page-returned metadata */
  }
  return { result_url: resultURL, result_title: resultTitle };
}

async function handleFill(msg) {
  const requestId = msg && typeof msg.request_id === "string" ? msg.request_id : "";
  const checked = validateFillMessage(msg);
  if (!checked.ok) return extensionResponse(requestId, false, "error");
  let tabs;
  try {
    tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  } catch (_) {
    return extensionResponse(requestId, false, "unavailable");
  }
  if (!tabs || tabs.length !== 1 || typeof tabs[0].id !== "number") {
    return extensionResponse(requestId, false, "unavailable");
  }
  const tab = tabs[0];
  if (typeof tab.url !== "string" || originFromUrl(tab.url) !== msg.origin) {
    return extensionResponse(requestId, false, "origin_mismatch");
  }
  const fillMode = typeof msg.fill_field === "string" && msg.fill_field ? "single_field" : "username_password";
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      world: "ISOLATED",
      func: injectLoginFields,
      args: [{
        origin: msg.origin,
        username_b64: msg.username,
        password_b64: msg.password,
        username_field: msg.username_field,
        password_field: msg.password_field,
        fill_username: msg.fill_username,
        fill_field: typeof msg.fill_field === "string" ? msg.fill_field : "",
        target_field: typeof msg.target_field === "string" ? msg.target_field : "",
        submit: msg.submit,
      }],
    });
    const result = results && results[0] && results[0].result;
    if (!result) return extensionResponse(requestId, false, "error");
    let meta = {
      filled: result.filled === true,
      submitted: result.submitted === true,
      fill_mode: fillMode,
      result_url: result.result_url || "",
      result_title: result.result_title || "",
    };
    if (result.ok && result.submitted) {
      const tabMeta = await waitForTabMetadata(tab.id, meta.result_url, meta.result_title);
      meta = { ...meta, ...tabMeta };
    }
    if (!result.ok) {
      return extensionResponse(requestId, false, result.status || "error", meta);
    }
    return extensionResponse(requestId, true, result.status || (result.submitted ? "submitted" : "filled"), meta);
  } catch (_) {
    return extensionResponse(requestId, false, "error");
  }
}

function connect() {
  port = chrome.runtime.connectNative(NATIVE_HOST);
  port.onMessage.addListener(async (msg) => {
    const response = await handleFill(msg);
    if (port) port.postMessage(response);
  });
  port.onDisconnect.addListener(() => {
    port = null;
    setTimeout(connect, 1000);
  });
}

connect();
