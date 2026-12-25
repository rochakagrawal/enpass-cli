# Enpass Agent Login Bridge — Muse cloud browser status

**Status (26 Dec 2026): BLOCKED pending Muse parent-browser platform confirmation.**

The same pinned Chromium MV3 extension is packaged for cloud use:

- Extension ID (public manifest `key`): `fcnbojnioladklnhnmdfjpahlflbfnbg`
- Native-messaging host name: `app.getquantumready.enpass_login_bridge`
- Package: `browser-extension/enpass-agent-login-fcnbojnioladklnhnmdfjpahlflbfnbg.zip`
  (sha256 `3504e2db0f93c6907378c003ee6e624710ced27024de81a58449d8dfbccfe98d`)
- Rebuild package: `scripts/package-agent-login-extension.sh`

## Hard platform requirements (must all be provided by Muse cloud browser)

1. **Custom extension install route**: load an unpacked/pinned MV3 extension
   in the normal persistent user browser profile (not headless/automation),
   keeping the pinned ID above so `allowed_origins` matches.
2. **Native messaging host route**: install
   `app.getquantumready.enpass_login_bridge.json` with `allowed_origins:
   ["chrome-extension://fcnbojnioladklnhnmdfjpahlflbfnbg/"]` and
   `path` pointing to the signed `enpass-agent-bridge` binary on the same
   machine/container as the cloud browser (or an approved equivalent native
   messaging proxy).
3. **Local IPC to runner**: the native host must create/access the 0600 Unix
   socket that `enpass-agent-sync-runner -mode website-login
   -login-bridge-socket ...` sends fill requests to, with filesystem access and
   stable process lifecycle in the cloud browser session.
4. **Normal tab semantics**: active top-level normal tab, exact origin URL
   available to `chrome.tabs`/`scripting`, `nativeMessaging` + `scripting` +
   `tabs` permissions and host permissions retained. No agent-controlled
   headless/remote-debug DOM path.

No documented custom extension/native-messaging install route was found in the
Muse docs provided; therefore cloud-browser fill is **not claimed working**.
The proven working Lightsail consumer is Chromium with `--load-extension` +
profile `NativeMessagingHosts` (see `docs/agent-vault-e2e.md`). Do not treat
that proof as evidence the Muse cloud browser can load the extension until the
parent platform confirms items 1–4 and a cloud smoke test passes.
