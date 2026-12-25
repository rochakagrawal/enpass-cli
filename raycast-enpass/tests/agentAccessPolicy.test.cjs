/* eslint-disable @typescript-eslint/no-var-requires */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const access = require("../.test-build/agentAccessPolicy.js");

function mkTemp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "agent-access-test-"));
}

test("server compromise warning is plain and explicit", () => {
  assert.match(access.MAC_OFF_SERVER_WARNING, /root on Lightsail can decrypt synced items without phone approval/i);
  assert.match(access.MAC_OFF_SERVER_WARNING, /not protection from a compromised server/i);
  assert.match(access.MAC_OFF_SERVER_WARNING, /encrypted item is copied to Lightsail/i);
});

test("origin normalization accepts https and loopback dummy pages only", () => {
  assert.equal(access.normalizeOrigin("https://COLEMANRESEARCH.com/login?x=1"), "https://colemanresearch.com");
  assert.equal(access.normalizeOrigin("https://example.com:443/path"), "https://example.com");
  assert.equal(access.normalizeOrigin("http://127.0.0.1:8080/login"), "http://127.0.0.1:8080");
  assert.equal(access.normalizeOrigin("http://localhost:3000/"), "http://localhost:3000");
  for (const bad of [
    "",
    "not a url",
    "http://colemanresearch.com/login",
    "ftp://example.com",
    "https://user:pass@example.com",
    "javascript:alert(1)",
  ]) {
    assert.throws(() => access.normalizeOrigin(bad), /URL|https|password|username/i, `accepted ${bad}`);
  }
});

test("entry origin helper reads URL field and fails closed when absent", () => {
  assert.equal(
    access.entryOriginFromFields([
      { type: "username", value: "dummy-user" },
      { type: "url", value: "https://colemanresearch.com/member/login" },
    ]),
    "https://colemanresearch.com",
  );
  assert.equal(
    access.entryOriginFromFields([{ type: "text", label: "Website", value: "https://example.com/x" }]),
    "https://example.com",
  );
  assert.throws(() => access.entryOriginFromFields([{ type: "username", value: "u" }]), /no URL field/i);
});

test("Mac-only access writes UUID/title/origin policy preserving existing command items", () => {
  const dir = mkTemp();
  const policyPath = path.join(dir, "agent-policy.json");
  assert.deepEqual(access.loadAgentAccessPolicy(policyPath), { version: 1, items: [] });

  const existing = {
    version: 1,
    items: [
      {
        uuid: "airlabs-existing",
        title: "Airlabs API key",
        field: "password",
        env: "AIRLABS_API_KEY",
        allowed_commands: ["/opt/homebrew/bin/python3"],
      },
    ],
  };
  fs.writeFileSync(policyPath, JSON.stringify(existing), { mode: 0o600 });
  let policy = access.loadAgentAccessPolicy(policyPath);
  assert.equal(policy.items.length, 1);

  policy = access.setAgentAccess(policy, {
    uuid: "11111111-2222-3333-4444-555555555555",
    title: "Coleman Research",
    url: "https://colemanresearch.com/login",
    allowAgentUseOnMac: true,
    allowMacOffSync: false,
  });
  const saved = access.saveAgentAccessPolicy(policyPath, policy);
  assert.equal(fs.statSync(policyPath).mode & 0o777, 0o600);
  assert.equal(saved.items.length, 2);
  assert.deepEqual(saved.items[0], existing.items[0], "existing command-secret policy entry must be preserved");

  const item = saved.items[1];
  assert.equal(item.uuid, "11111111-2222-3333-4444-555555555555");
  assert.equal(item.title, "Coleman Research");
  assert.equal(item.origin, "https://colemanresearch.com");
  assert.deepEqual(item.allowed_origins, ["https://colemanresearch.com"]);
  assert.equal(item.kind, "website_login");
  assert.equal(item.mac_only, true);
  assert.equal(item.command_execution_allowed, false);
  assert.equal(item.sync_allowed, false);
  assert.equal(item.mac_off_allowed, false);
  assert.equal(item.username_field, "username");
  assert.equal(item.password_field, "password");
  assert.equal(item.risk_class, "low_risk");
  assert.equal(item.max_expiry_seconds, 3600);

  // The same file can be loaded back for the Raycast view.
  const loaded = access.loadAgentAccessPolicy(policyPath);
  const view = access.findAgentAccess(loaded, item.uuid);
  assert.equal(view.title, "Coleman Research");
  assert.equal(view.origin, "https://colemanresearch.com");
  assert.equal(view.syncAllowed, false);
  assert.equal(access.findAgentAccess(loaded, "airlabs-existing"), undefined);
  assert.equal(fs.readFileSync(policyPath, "utf8").includes("dummy-password"), false);
});

test("Mac-off sync requires Mac checkbox, defaults off, and turning Mac off removes item", () => {
  let policy = { version: 1, items: [] };
  const base = {
    uuid: "u-coleman",
    title: "Coleman Research",
    url: "https://colemanresearch.com/login",
  };
  assert.throws(
    () => access.setAgentAccess(policy, { ...base, allowAgentUseOnMac: false, allowMacOffSync: true }),
    /Allow agent use on Mac must be enabled before Mac-off sync/i,
  );
  assert.throws(
    () => access.setAgentAccess(policy, { ...base, allowAgentUseOnMac: true, allowMacOffSync: false, url: "http://colemanresearch.com" }),
    /requires https/i,
  );
  assert.deepEqual(policy, { version: 1, items: [] });

  policy = access.setAgentAccess(policy, {
    ...base,
    allowAgentUseOnMac: true,
    allowMacOffSync: false,
  });
  assert.equal(access.findAgentAccess(policy, "u-coleman").syncAllowed, false);
  assert.equal(access.findAgentAccess(policy, "u-coleman").item.sync_allowed, false);

  policy = access.setAgentAccess(policy, {
    ...base,
    title: "Coleman Research Updated",
    url: "https://colemanresearch.com/other/login",
    allowAgentUseOnMac: true,
    allowMacOffSync: true,
  });
  const synced = access.findAgentAccess(policy, "u-coleman");
  assert.equal(synced.title, "Coleman Research Updated");
  assert.equal(synced.origin, "https://colemanresearch.com");
  assert.equal(synced.syncAllowed, true);
  assert.equal(synced.item.sync_allowed, true);
  assert.equal(synced.item.mac_off_allowed, true);
  assert.equal(policy.items.length, 1, "same UUID updates in place");

  // Turning off Mac access (even with stale sync flag) removes the item and
  // refuses a contradictory sync-only request.
  assert.throws(
    () => access.setAgentAccess(policy, { ...base, allowAgentUseOnMac: false, allowMacOffSync: true }),
    /must be enabled before/i,
  );
  policy = access.setAgentAccess(policy, { ...base, allowAgentUseOnMac: false, allowMacOffSync: false });
  assert.equal(policy.items.length, 0);
  assert.equal(access.findAgentAccess(policy, "u-coleman"), undefined);
});

test("refuses to overwrite an existing command-secret policy for same UUID", () => {
  const policy = {
    version: 1,
    items: [{ uuid: "u-shared", title: "Shared", field: "password", env: "DUMMY_KEY", allowed_commands: ["python3"] }],
  };
  assert.throws(
    () =>
      access.setAgentAccess(policy, {
        uuid: "u-shared",
        title: "Shared",
        url: "https://example.com",
        allowAgentUseOnMac: true,
        allowMacOffSync: false,
      }),
    /already has a command-secret agent policy/i,
  );
  assert.equal(policy.items.length, 1);
});

test("accessChanged detects checkbox-only edits for Edit form", () => {
  const none = undefined;
  assert.equal(access.accessChanged(none, false, false), false);
  assert.equal(access.accessChanged(none, true, false), true);
  let policy = access.setAgentAccess({ version: 1, items: [] }, {
    uuid: "u1",
    title: "Site",
    url: "https://example.com",
    allowAgentUseOnMac: true,
    allowMacOffSync: false,
  });
  const view = access.findAgentAccess(policy, "u1");
  assert.equal(access.accessChanged(view, true, false), false);
  assert.equal(access.accessChanged(view, true, true), true);
  assert.equal(access.accessChanged(view, false, false), true);
});
