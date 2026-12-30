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
  assert.equal(item.max_expiry_seconds, 100 * 365 * 24 * 60 * 60);
  assert.equal(access.DEFAULT_SYNC_MAX_EXPIRY_SECONDS, 100 * 365 * 24 * 60 * 60);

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


test("two Raycast options only: Remote Vault label and plain server risk text", () => {
  assert.equal(access.REMOTE_VAULT_LABEL, "Add to Remote Vault (Mac-off sync to Lightsail)");
  assert.match(access.MAC_OFF_SERVER_WARNING, /root on Lightsail can decrypt synced items without phone approval/i);
  assert.match(access.MAC_OFF_SERVER_WARNING, /not protection from a compromised server/i);
});

test("single Remote Vault toggle sets all three flags on and off clears all", () => {
  const base = {
    uuid: "u-coleman",
    title: "Coleman Research",
    url: "https://colemanresearch.com/login",
    passwordField: "password",
  };
  let agentPolicy = { version: 1, items: [] };
  let legacyPolicy = { version: 1, items: [] };
  let next = access.setRemoteVaultAccess(agentPolicy, legacyPolicy, {
    ...base,
    allowAgentUseOnMac: true,
    allowMacOffSync: true,
  });
  const item = access.findAgentAccess(next.agentPolicy, "u-coleman");
  assert.equal(item.syncAllowed, true);
  assert.equal(item.item.sync_allowed, true);
  assert.equal(item.item.mac_off_allowed, true);
  assert.equal(item.item.mac_allowed, true);
  assert.equal(item.item.command_execution_allowed, false);
  const legacyEntry = next.legacyPolicy.items.find((entry) => entry.item_uuid === "u-coleman");
  assert.ok(legacyEntry, "legacy remote opt-in entry must be added");
  assert.equal(legacyEntry.field, "password");
  assert.equal(legacyEntry.title, "Coleman Research");
  assert.match(legacyEntry.env, /^[A-Z0-9_]+$/);

  // Turning Remote Vault off keeps Mac use but clears sync flags and legacy opt-in.
  next = access.setRemoteVaultAccess(next.agentPolicy, next.legacyPolicy, {
    ...base,
    allowAgentUseOnMac: true,
    allowMacOffSync: false,
  });
  const offItem = access.findAgentAccess(next.agentPolicy, "u-coleman");
  assert.equal(offItem.syncAllowed, false);
  assert.equal(offItem.item.sync_allowed, false);
  assert.equal(offItem.item.mac_off_allowed, false);
  assert.equal(next.legacyPolicy.items.length, 0);

  // Turning Remote Vault on then Mac use off removes item and legacy entry too.
  next = access.setRemoteVaultAccess(next.agentPolicy, next.legacyPolicy, {
    ...base,
    allowAgentUseOnMac: true,
    allowMacOffSync: true,
  });
  next = access.setRemoteVaultAccess(next.agentPolicy, next.legacyPolicy, {
    ...base,
    allowAgentUseOnMac: false,
    allowMacOffSync: false,
  });
  assert.equal(next.agentPolicy.items.length, 0);
  assert.equal(next.legacyPolicy.items.length, 0);
});

test("migration fail closed: both sync flags on stays on, only one on becomes off", () => {
  const old = {
    version: 1,
    items: [
      {
        uuid: "both-on",
        title: "Coleman Research",
        kind: "website_login",
        origin: "https://colemanresearch.com",
        allowed_origins: ["https://colemanresearch.com"],
        mac_only: true,
        mac_allowed: true,
        command_execution_allowed: false,
        sync_allowed: true,
        mac_off_allowed: true,
        risk_class: "low_risk",
        field: "password",
        username_field: "username",
        password_field: "password",
        max_requests_per_hour: 10,
        max_expiry_seconds: 3600,
      },
      {
        uuid: "only-sync",
        title: "Only sync flag",
        kind: "website_login",
        origin: "https://example.com",
        allowed_origins: ["https://example.com"],
        mac_only: true,
        mac_allowed: true,
        command_execution_allowed: false,
        sync_allowed: true,
        mac_off_allowed: false,
        risk_class: "low_risk",
        field: "password",
        username_field: "username",
        password_field: "password",
        max_requests_per_hour: 10,
        max_expiry_seconds: 3600,
      },
      {
        uuid: "only-macoff",
        title: "Only mac off flag",
        kind: "website_login",
        origin: "https://example.com",
        allowed_origins: ["https://example.com"],
        mac_only: true,
        mac_allowed: true,
        command_execution_allowed: false,
        sync_allowed: false,
        mac_off_allowed: true,
        risk_class: "low_risk",
        field: "password",
        username_field: "username",
        password_field: "password",
        max_requests_per_hour: 10,
        max_expiry_seconds: 3600,
      },
    ],
  };
  const migrated = access.migrateAgentAccessPolicy(old);
  const both = access.findAgentAccess(migrated, "both-on");
  assert.equal(both.syncAllowed, true);
  assert.equal(both.item.sync_allowed, true);
  assert.equal(both.item.mac_off_allowed, true);
  for (const uuid of ["only-sync", "only-macoff"]) {
    const view = access.findAgentAccess(migrated, uuid);
    assert.equal(view.syncAllowed, false, `${uuid} must fail closed`);
    assert.equal(view.item.sync_allowed, false);
    assert.equal(view.item.mac_off_allowed, false);
  }
});

test("combined migration requires both old Remote Vault states; only-one-on clears all", () => {
  const item = (uuid, sync, macOff) => ({
    uuid,
    title: uuid,
    kind: "website_login",
    origin: "https://example.com",
    allowed_origins: ["https://example.com"],
    mac_only: true,
    mac_allowed: true,
    command_execution_allowed: false,
    sync_allowed: sync,
    mac_off_allowed: macOff,
    risk_class: "low_risk",
    field: "password",
    username_field: "username",
    password_field: "password",
    max_requests_per_hour: 10,
    max_expiry_seconds: 3600,
  });
  const legacyEntry = (uuid) => ({
    item_uuid: uuid,
    title: uuid,
    field: "password",
    env: "DUMMY_KEY",
    allowed_commands: ["/opt/homebrew/bin/python3"],
    timeout_seconds: 30,
  });
  const agentPolicy = {
    version: 1,
    items: [item("both-on", true, true), item("agent-only", true, true), item("legacy-only", false, false), item("partial", true, false)],
  };
  const legacyPolicy = {
    version: 1,
    items: [legacyEntry("both-on"), legacyEntry("legacy-only"), legacyEntry("partial")],
  };
  const migrated = access.migrateRemoteVaultPolicies(agentPolicy, legacyPolicy);
  assert.equal(access.findAgentAccess(migrated.agentPolicy, "both-on").syncAllowed, true);
  assert.equal(migrated.legacyPolicy.items.some((entry) => entry.item_uuid === "both-on"), true);
  for (const uuid of ["agent-only", "legacy-only", "partial"]) {
    const view = access.findAgentAccess(migrated.agentPolicy, uuid);
    assert.equal(view.syncAllowed, false, `${uuid} must fail closed`);
    assert.equal(view.item.sync_allowed, false);
    assert.equal(view.item.mac_off_allowed, false);
    assert.equal(migrated.legacyPolicy.items.some((entry) => entry.item_uuid === uuid), false, `${uuid} legacy opt-in must be cleared`);
  }
});
