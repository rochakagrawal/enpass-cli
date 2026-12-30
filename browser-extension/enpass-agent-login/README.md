# Enpass Agent Login Bridge extension

Pinned public key gives extension ID **`fcnbojnioladklnhnmdfjpahlflbfnbg`**.
Native-messaging host name is **`app.getquantumready.enpass_login_bridge`**
(hyphens are rejected by Chrome's native-messaging name rules).

The extension only fills an already-approved login via a single bridge request:
it checks the active top-level tab origin exactly, fills visible username/password
fields with native setter + input/change events, submits the login form when the approved request asks for submit (default website_login), supports explicit fill-only and single page-field fill, does not submit if a captcha/MFA challenge is detected or fields/origin fail, and returns metadata only (`ok`, `status`, `filled`, `submitted`, result URL origin+path with query/fragment stripped, sanitized title). It never returns field values.

- Mac Chrome: run `scripts/install-agent-login-bridge.sh --browser chrome`;
  load this folder unpacked via `chrome://extensions` (Developer mode).
- Mac Edge: run `scripts/install-agent-login-bridge.sh --browser edge`
  (writes `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/app.getquantumready.enpass_login_bridge.json`);
  load this same folder unpacked via `edge://extensions` (Developer mode).
  The extension code is unchanged — Edge supports the same Chromium MV3
  `chrome.*` APIs (`runtime.connectNative`, `tabs`, `scripting`) and the
  pinned ID `fcnbojnioladklnhnmdfjpahlflbfnbg`; Windows is not built.
- Linux Chromium (custom profile):
  `scripts/install-agent-login-bridge.sh --browser chromium --native-hosts-dir "$PROFILE/NativeMessagingHosts"`;
  launch with `--user-data-dir="$PROFILE" --disable-extensions-except=<abs folder> --load-extension=<abs folder>`.
- Build bridge: `go build -o bin/enpass-agent-bridge ./cmd/enpass-agent-bridge` (sign on Mac).
- Broker: pass `-login-bridge-socket ~/.agent-vault/login-bridge.sock`.
- Cloud package: `browser-extension/enpass-agent-login-fcnbojnioladklnhnmdfjpahlflbfnbg.zip`;
  see `docs/agent-vault-muse-cloud-browser.md` for the Muse cloud-browser
  platform blocker (custom extension + native messaging install route not yet confirmed).
- Tests: `node fill.test.mjs`; real Chromium dummy proof via
  `scripts/run-lightsail-login-e2e.sh`.
