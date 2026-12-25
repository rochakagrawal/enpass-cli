import {
  extensionResponse,
  injectLoginFields,
  originFromUrl,
  validateFillMessage,
} from "./fill.js";

const NATIVE_HOST = "app.getquantumready.enpass_login_bridge";
let port = null;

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
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      world: "ISOLATED",
      func: injectLoginFields,
      args: [{
        origin: msg.origin,
        username_b64: msg.username,
        password_b64: msg.password,
        fill_username: msg.fill_username,
      }],
    });
    const result = results && results[0] && results[0].result;
    if (!result || !result.ok) {
      return extensionResponse(requestId, false, (result && result.status) || "error");
    }
    return extensionResponse(requestId, true, "filled");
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
