"use strict";

function b64urlToBuf(value) {
  if (typeof value !== "string") return value;
  const pad = "=".repeat((4 - (value.length % 4)) % 4);
  const b64 = (value + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function bufToB64url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function setMessage(text, kind) {
  const el = document.getElementById("message");
  if (!el) return;
  el.textContent = text || "";
  el.className = "message" + (kind ? " " + kind : "");
}

function transformCreationOptions(options) {
  const pk = options.publicKey;
  pk.challenge = b64urlToBuf(pk.challenge);
  if (pk.user && pk.user.id) pk.user.id = b64urlToBuf(pk.user.id);
  if (Array.isArray(pk.excludeCredentials)) {
    pk.excludeCredentials = pk.excludeCredentials.map((c) => Object.assign({}, c, { id: b64urlToBuf(c.id) }));
  }
  return { publicKey: pk, mediation: options.mediation || undefined };
}

function transformRequestOptions(options) {
  const pk = options.publicKey;
  pk.challenge = b64urlToBuf(pk.challenge);
  if (Array.isArray(pk.allowCredentials)) {
    pk.allowCredentials = pk.allowCredentials.map((c) => Object.assign({}, c, { id: b64urlToBuf(c.id) }));
  }
  return { publicKey: pk };
}

function serializeCredential(cred, isRegistration) {
  const out = {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
  };
  if (cred.authenticatorAttachment) out.authenticatorAttachment = cred.authenticatorAttachment;
  if (isRegistration) {
    const resp = cred.response;
    out.response = {
      clientDataJSON: bufToB64url(resp.clientDataJSON),
      attestationObject: bufToB64url(resp.attestationObject),
    };
    if (typeof resp.getTransports === "function") out.response.transports = resp.getTransports();
  } else {
    const resp = cred.response;
    out.response = {
      clientDataJSON: bufToB64url(resp.clientDataJSON),
      authenticatorData: bufToB64url(resp.authenticatorData),
      signature: bufToB64url(resp.signature),
    };
    if (resp.userHandle) out.response.userHandle = bufToB64url(resp.userHandle);
  }
  return out;
}

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    credentials: "same-origin",
    cache: "no-store",
  });
  let data = {};
  try { data = await res.json(); } catch (_) {}
  if (!res.ok) {
    const msg = data && data.error ? data.error : "Request failed (" + res.status + ")";
    throw new Error(msg);
  }
  return data;
}

function initRegister() {
  const form = document.getElementById("register-form");
  const tokenInput = document.getElementById("token");
  const button = document.getElementById("register-btn");
  if (!form || !tokenInput || !button) return;

  if (location.hash) {
    const match = location.hash.match(/(?:^#|&)token=([^&]+)/);
    if (match) {
      try { tokenInput.value = decodeURIComponent(match[1]); } catch (_) { tokenInput.value = match[1]; }
    }
    try { history.replaceState(null, "", location.pathname + location.search); } catch (_) {}
  }

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const token = tokenInput.value.trim();
    if (!token) { setMessage("Enter the enrollment token.", "deny"); return; }
    if (!window.PublicKeyCredential || !navigator.credentials) {
      setMessage("This browser does not support passkeys.", "deny");
      return;
    }
    button.disabled = true;
    setMessage("Waiting for Face ID…", "");
    try {
      const begin = await postJSON("/api/register/begin", { token });
      const publicKey = transformCreationOptions({ publicKey: begin.publicKey, mediation: undefined });
      const cred = await navigator.credentials.create(publicKey);
      if (!cred) throw new Error("Passkey creation was cancelled.");
      setMessage("Verifying passkey…", "");
      await postJSON("/api/register/finish", {
        flow_id: begin.flow_id,
        credential: serializeCredential(cred, true),
      });
      tokenInput.value = "";
      setMessage("Passkey registered. You can close this page and use approval pages on this iPhone.", "ok");
      button.textContent = "Registered";
    } catch (err) {
      setMessage(err && err.message ? err.message : "Registration failed.", "deny");
      button.disabled = false;
    }
  });
}

function formatRemaining(seconds) {
  if (seconds < 0) seconds = 0;
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return m + ":" + String(s).padStart(2, "0");
}

function initApprove() {
  const main = document.querySelector("main.approve");
  if (!main) return;
  const requestId = main.dataset.requestId;
  const status = main.dataset.status;
  const expiresAt = parseInt(main.dataset.expiresAt || "0", 10);
  const approveBtn = document.getElementById("approve-btn");
  const denyBtn = document.getElementById("deny-btn");
  const statusText = document.getElementById("status-text");
  const countdown = document.getElementById("countdown");

  function updateCountdown() {
    if (!countdown) return;
    const remaining = expiresAt - Math.floor(Date.now() / 1000);
    countdown.textContent = formatRemaining(remaining);
    if (remaining <= 0) {
      countdown.textContent = "0:00";
      if (statusText && statusText.textContent === "pending") statusText.textContent = "expired";
      if (approveBtn) approveBtn.disabled = true;
      if (denyBtn) denyBtn.disabled = true;
    }
  }
  if (countdown) {
    updateCountdown();
    setInterval(updateCountdown, 1000);
  }
  if (status !== "pending") return;

  if (approveBtn) {
    approveBtn.addEventListener("click", async () => {
      if (!window.PublicKeyCredential || !navigator.credentials) {
        setMessage("This browser does not support passkeys.", "deny");
        return;
      }
      approveBtn.disabled = true;
      if (denyBtn) denyBtn.disabled = true;
      setMessage("Waiting for Face ID…", "");
      try {
        const res = await fetch("/api/approve/" + encodeURIComponent(requestId) + "/options", { cache: "no-store" });
        let data = {};
        try { data = await res.json(); } catch (_) {}
        if (!res.ok) throw new Error(data.error || "Could not start approval (" + res.status + ")");
        const cred = await navigator.credentials.get(transformRequestOptions(data));
        if (!cred) throw new Error("Passkey approval was cancelled.");
        setMessage("Verifying approval…", "");
        await postJSON("/api/approve/" + encodeURIComponent(requestId) + "/assertion", serializeCredential(cred, false));
        if (statusText) statusText.textContent = "approved";
        main.dataset.status = "approved";
        setMessage("Approved. You can close this page.", "ok");
        if (countdown) countdown.textContent = "done";
      } catch (err) {
        setMessage(err && err.message ? err.message : "Approval failed.", "deny");
        approveBtn.disabled = false;
        if (denyBtn) denyBtn.disabled = false;
      }
    });
  }

  if (denyBtn) {
    denyBtn.addEventListener("click", async () => {
      approveBtn && (approveBtn.disabled = true);
      denyBtn.disabled = true;
      try {
        await postJSON("/api/approve/" + encodeURIComponent(requestId) + "/deny", {});
        if (statusText) statusText.textContent = "denied";
        main.dataset.status = "denied";
        setMessage("Denied. The runner will not continue.", "deny");
        if (countdown) countdown.textContent = "denied";
      } catch (err) {
        setMessage(err && err.message ? err.message : "Deny failed.", "deny");
        if (approveBtn) approveBtn.disabled = false;
        denyBtn.disabled = false;
      }
    });
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const page = document.body.dataset.page;
  if (page === "register") initRegister();
  if (page === "approve") initApprove();
});
