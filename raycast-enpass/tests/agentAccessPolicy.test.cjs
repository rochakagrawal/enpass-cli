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

test("unticking Remote Vault marks item revoked with pending tombstone; re-enabling clears it", () => {
  const base = {
    uuid: "u-coleman-revoke",
    title: "Coleman Research",
    url: "https://colemanresearch.com/login",
    passwordField: "password",
    now: "2026-12-30T10:00:00.000Z",
  };
  let next = access.setRemoteVaultAccess(
    { version: 1, items: [] },
    { version: 1, items: [] },
    { ...base, allowAgentUseOnMac: true, allowMacOffSync: true },
  );
  assert.equal(access.findAgentAccess(next.agentPolicy, "u-coleman-revoke").syncAllowed, true);

  // Untick Remote Vault, keep Mac use: Mac-only, revoked markers, tombstone.
  next = access.setRemoteVaultAccess(next.agentPolicy, next.legacyPolicy, {
    ...base,
    allowAgentUseOnMac: true,
    allowMacOffSync: false,
  });
  const view = access.findAgentAccess(next.agentPolicy, "u-coleman-revoke");
  assert.equal(view.syncAllowed, false);
  assert.equal(view.remoteVaultRevoked, true);
  assert.equal(view.revocationPending, true);
  assert.equal(view.item.sync_allowed, false);
  assert.equal(view.item.mac_off_allowed, false);
  assert.equal(view.item.remote_vault_revoked, true);
  assert.equal(view.item.remote_vault_revoked_at, "2026-12-30T10:00:00.000Z");
  assert.equal(view.item.revocation_pending, true);
  assert.equal(next.legacyPolicy.items.length, 0);
  const tombstone = access.findRevokedRemoteVaultItem(next.agentPolicy, "u-coleman-revoke");
  assert.ok(tombstone, "revoked tombstone must survive in policy");
  assert.equal(tombstone.revoked_at, "2026-12-30T10:00:00.000Z");
  assert.equal(tombstone.revocation_export_pending, true);
  assert.equal(tombstone.title, "Coleman Research");
  assert.equal(access.remoteVaultRevocationPending(next.agentPolicy, "u-coleman-revoke"), true);
  assert.equal(access.pendingRemoteVaultRevocations(next.agentPolicy).length, 1);

  // Re-enabling Remote Vault clears tombstone and revoked markers.
  next = access.setRemoteVaultAccess(next.agentPolicy, next.legacyPolicy, {
    ...base,
    allowAgentUseOnMac: true,
    allowMacOffSync: true,
  });
  const backOn = access.findAgentAccess(next.agentPolicy, "u-coleman-revoke");
  assert.equal(backOn.syncAllowed, true);
  assert.equal(backOn.remoteVaultRevoked, false);
  assert.equal(backOn.revocationPending, false);
  assert.equal(backOn.item.remote_vault_revoked, undefined);
  assert.equal(access.findRevokedRemoteVaultItem(next.agentPolicy, "u-coleman-revoke"), undefined);
  assert.equal(next.agentPolicy.revoked_remote_vault_items, undefined);
});

test("deleting opt-in while synced leaves revoked tombstone; never-synced Mac-only leaves none", () => {
  const base = {
    uuid: "u-delete-sync",
    title: "Coleman Research",
    url: "https://colemanresearch.com/login",
    now: "2026-12-30T11:00:00.000Z",
  };
  let next = access.setRemoteVaultAccess(
    { version: 1, items: [] },
    { version: 1, items: [] },
    { ...base, allowAgentUseOnMac: true, allowMacOffSync: true },
  );
  next = access.setRemoteVaultAccess(next.agentPolicy, next.legacyPolicy, {
    ...base,
    allowAgentUseOnMac: false,
    allowMacOffSync: false,
  });
  assert.equal(next.agentPolicy.items.length, 0, "deleted opt-in item must be gone");
  assert.equal(next.legacyPolicy.items.length, 0);
  const tombstone = access.findRevokedRemoteVaultItem(next.agentPolicy, "u-delete-sync");
  assert.ok(tombstone, "deleting a synced opt-in must leave a revoked tombstone");
  assert.equal(tombstone.revocation_export_pending, true);

  // Mac-only (never synced): deleting creates no tombstone.
  let macOnly = access.setRemoteVaultAccess(
    { version: 1, items: [] },
    { version: 1, items: [] },
    { ...base, uuid: "u-mac-only", allowAgentUseOnMac: true, allowMacOffSync: false },
  );
  macOnly = access.setRemoteVaultAccess(macOnly.agentPolicy, macOnly.legacyPolicy, {
    ...base,
    uuid: "u-mac-only",
    allowAgentUseOnMac: false,
    allowMacOffSync: false,
  });
  assert.equal(macOnly.agentPolicy.items.length, 0);
  assert.equal(access.findRevokedRemoteVaultItem(macOnly.agentPolicy, "u-mac-only"), undefined);

  // removeAgentAccess directly behaves the same.
  const removed = access.removeAgentAccess(
    access.setAgentAccess({ version: 1, items: [] }, {
      uuid: "u-direct",
      title: "Site",
      url: "https://example.com",
      allowAgentUseOnMac: true,
      allowMacOffSync: true,
      now: "2026-12-30T12:00:00.000Z",
    }),
    "u-direct",
    "2026-12-30T12:05:00.000Z",
  );
  assert.equal(removed.items.length, 0);
  assert.equal(access.findRevokedRemoteVaultItem(removed, "u-direct").revoked_at, "2026-12-30T12:05:00.000Z");
});

test("revoked tombstone and markers survive save/load round-trip (0600)", () => {
  const dir = mkTemp();
  const policyPath = path.join(dir, "agent-policy.json");
  let policy = access.setAgentAccess({ version: 1, items: [] }, {
    uuid: "u-roundtrip",
    title: "Coleman Research",
    url: "https://colemanresearch.com/login",
    allowAgentUseOnMac: true,
    allowMacOffSync: true,
    now: "2026-12-30T10:00:00.000Z",
  });
  policy = access.setAgentAccess(policy, {
    uuid: "u-roundtrip",
    title: "Coleman Research",
    url: "https://colemanresearch.com/login",
    allowAgentUseOnMac: true,
    allowMacOffSync: false,
    now: "2026-12-30T10:30:00.000Z",
  });
  const saved = access.saveAgentAccessPolicy(policyPath, policy);
  assert.equal(fs.statSync(policyPath).mode & 0o777, 0o600);
  assert.equal(saved.revoked_remote_vault_items.length, 1);
  const loaded = access.loadAgentAccessPolicy(policyPath);
  const view = access.findAgentAccess(loaded, "u-roundtrip");
  assert.equal(view.revocationPending, true);
  assert.equal(view.item.remote_vault_revoked, true);
  assert.equal(loaded.revoked_remote_vault_items[0].uuid, "u-roundtrip");
});

test("pre-permanent 3600 max_expiry migrates to permanent on load/save; new items are permanent", () => {
  const dir = mkTemp();
  const policyPath = path.join(dir, "agent-policy.json");
  const old = {
    version: 1,
    items: [{
      uuid: "u-old-3600",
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
    }],
  };
  fs.writeFileSync(policyPath, JSON.stringify(old), { mode: 0o600 });
  const loaded = access.loadAgentAccessPolicy(policyPath);
  assert.equal(access.findAgentAccess(loaded, "u-old-3600").item.max_expiry_seconds, 3153600000);
  const saved = access.saveAgentAccessPolicy(policyPath, loaded);
  assert.equal(saved.items[0].max_expiry_seconds, 3153600000);
  assert.ok(fs.readFileSync(policyPath, "utf8").includes("3153600000"));
  // Direct migration helper agrees.
  assert.equal(access.migrateAgentAccessPolicy(old).items[0].max_expiry_seconds, 3153600000);
  assert.equal(access.DEFAULT_SYNC_MAX_EXPIRY_SECONDS, 3153600000);
});

test("revocation export command is metadata-only and instruction states Lightsail copy survives untick", () => {
  const argv = access.buildRevocationExportArgv("u-coleman-revoke", {
    binaryPath: "~/dev/enpass-cli/bin/enpass-agent-sync-export",
    outDir: "~/.agent-vault/mac-sync-export",
    issuerKeyPath: "~/.agent-vault/sync-issuer.ed25519.hex",
  });
  assert.equal(argv[1], "-revoke");
  assert.equal(argv[2], "-uuid");
  assert.equal(argv[3], "u-coleman-revoke");
  assert.ok(!argv.includes("-vault-path"), "revoke must not need vault access");
  assert.ok(!argv.includes("-recipient-public-key"), "revoke must not need recipient key");
  assert.ok(!argv.join(" ").includes("password"), "revoke argv must contain no secret field value");
  const command = access.buildRevocationExportCommand("u-coleman-revoke");
  assert.match(command, /enpass-agent-sync-export -revoke -uuid u-coleman-revoke/);
  const instruction = access.remoteVaultRemovalInstruction("u-coleman-revoke", { title: "Coleman Research" });
  assert.match(instruction, /NOT deleted yet/);
  assert.match(instruction, /marks it revoked in the Mac policy/);
  assert.match(instruction, /apply-remote-vault-revocation\.sh --uuid u-coleman-revoke/);
  assert.match(instruction, /revocation-state/);
  assert.match(instruction, /list_opted_items no longer shows it/);
  assert.match(access.REMOTE_VAULT_NOT_DELETED_NOTICE, /Lightsail copy is NOT deleted yet/);
});

test("attemptRemoteVaultRevocationExport clears pending on success and keeps it on failure", async () => {
  const base = {
    uuid: "u-attempt",
    title: "Coleman Research",
    url: "https://colemanresearch.com/login",
    now: "2026-12-30T10:00:00.000Z",
  };
  let policy = access.setAgentAccess({ version: 1, items: [] }, {
    ...base, allowAgentUseOnMac: true, allowMacOffSync: true,
  });
  policy = access.setAgentAccess(policy, {
    ...base, allowAgentUseOnMac: true, allowMacOffSync: false, now: "2026-12-30T10:10:00.000Z",
  });
  assert.equal(access.remoteVaultRevocationPending(policy, "u-attempt"), true);

  // Failing runner: pending stays, exact manual command surfaced.
  const failed = await access.attemptRemoteVaultRevocationExport(policy, "u-attempt", {
    runner: async () => ({ status: 1, stderr: "no such binary" }),
  });
  assert.equal(failed.ok, false);
  assert.equal(failed.attempted, true);
  assert.match(failed.command, /-revoke -uuid u-attempt/);
  assert.match(failed.message, /NOT deleted yet/);
  assert.equal(access.remoteVaultRevocationPending(failed.policy, "u-attempt"), true);

  // Succeeding runner: pending clears, exported_at stamped, item mirrors cleared.
  let seenArgv;
  const ok = await access.attemptRemoteVaultRevocationExport(policy, "u-attempt", {
    now: "2026-12-30T10:15:00.000Z",
    runner: async (argv) => { seenArgv = argv; return { status: 0 }; },
  });
  assert.equal(ok.ok, true);
  assert.equal(seenArgv[1], "-revoke");
  assert.equal(seenArgv[3], "u-attempt");
  assert.equal(access.remoteVaultRevocationPending(ok.policy, "u-attempt"), false);
  const tombstone = access.findRevokedRemoteVaultItem(ok.policy, "u-attempt");
  assert.equal(tombstone.revocation_exported_at, "2026-12-30T10:15:00.000Z");
  assert.equal(access.findAgentAccess(ok.policy, "u-attempt").item.revocation_pending, false);
  assert.match(ok.message, /apply-remote-vault-revocation\.sh --uuid u-attempt/);
  assert.match(ok.message, /still active until applied/);

  // No tombstone: attempted=false, policy untouched.
  const none = await access.attemptRemoteVaultRevocationExport({ version: 1, items: [] }, "u-unknown", {
    runner: async () => ({ status: 0 }),
  });
  assert.equal(none.attempted, false);
  assert.equal(none.ok, false);
});

test("default revocation runner executes a (dummy) exporter binary and fails closed when missing", async () => {
  const dir = mkTemp();
  const fake = path.join(dir, "fake-exporter.sh");
  const argsFile = path.join(dir, "argv.txt");
  fs.writeFileSync(fake, `#!/bin/sh\nprintf '%s\\n' "$@" > ${JSON.stringify(argsFile)}\n`, { mode: 0o755 });
  let policy = access.setAgentAccess({ version: 1, items: [] }, {
    uuid: "u-spawn",
    title: "Site",
    url: "https://example.com",
    allowAgentUseOnMac: true,
    allowMacOffSync: true,
    now: "2026-12-30T10:00:00.000Z",
  });
  policy = access.setAgentAccess(policy, {
    uuid: "u-spawn",
    title: "Site",
    url: "https://example.com",
    allowAgentUseOnMac: true,
    allowMacOffSync: false,
    now: "2026-12-30T10:10:00.000Z",
  });
  const attempt = await access.attemptRemoteVaultRevocationExport(policy, "u-spawn", {
    binaryPath: fake,
    outDir: path.join(dir, "out"),
  });
  assert.equal(attempt.ok, true, attempt.message);
  const recorded = fs.readFileSync(argsFile, "utf8");
  assert.match(recorded, /^-revoke$/m);
  assert.match(recorded, /^-uuid$/m);
  assert.match(recorded, /u-spawn/);

  const missing = await access.attemptRemoteVaultRevocationExport(policy, "u-spawn", {
    binaryPath: path.join(dir, "does-not-exist"),
  });
  assert.equal(missing.ok, false);
  assert.equal(access.remoteVaultRevocationPending(missing.policy, "u-spawn"), true);
});

test("unified Remote Vault listing groups by kind, dedupes .avb over .cms, excludes revoked/Mac-only", () => {
  const agentPolicy = {
    version: 1,
    items: [
      {
        uuid: "u-login",
        title: "Dummy Login",
        kind: "website_login",
        origin: "https://dummy.example",
        allowed_origins: ["https://dummy.example"],
        sync_allowed: true,
        mac_off_allowed: true,
        field: "password",
        username_field: "username",
        password_field: "password",
      },
      {
        uuid: "u-key",
        title: "Dummy API Key",
        kind: "api_key",
        field: "password",
        env: "DUMMY_API_KEY",
        allowed_commands: ["/opt/homebrew/bin/python3"],
        timeout_seconds: 45,
        sync_allowed: true,
        mac_off_allowed: true,
      },
      {
        uuid: "u-mac-only",
        title: "Mac Only Login",
        kind: "website_login",
        origin: "https://maconly.example",
        allowed_origins: ["https://maconly.example"],
        sync_allowed: false,
        mac_off_allowed: false,
        field: "password",
        password_field: "password",
      },
      {
        uuid: "u-revoked",
        title: "Revoked Login",
        kind: "website_login",
        origin: "https://revoked.example",
        allowed_origins: ["https://revoked.example"],
        sync_allowed: true,
        mac_off_allowed: true,
        remote_vault_revoked: true,
        field: "password",
        password_field: "password",
      },
    ],
    revoked_remote_vault_items: [{ uuid: "u-revoked", revoked_at: "2027-01-01T00:00:00Z", revocation_export_pending: true }],
  };
  const legacyPolicy = {
    version: 1,
    items: [
      // Same uuid+field as the website-login row: .avb must win, no double export.
      { item_uuid: "u-login", title: "Dummy Login", field: "password", env: "DUMMY_LOGIN_PASSWORD", allowed_commands: ["/opt/homebrew/bin/python3"], timeout_seconds: 30 },
      { item_uuid: "u-legacy", title: "Legacy Token", field: "token", env: "LEGACY_TOKEN", allowed_commands: ["python3"], timeout_seconds: 30 },
    ],
  };
  const rows = access.listRemoteVaultExportItems(agentPolicy, legacyPolicy);
  assert.deepEqual(rows.map((r) => [r.uuid, r.kind, r.bundle]), [
    ["u-login", "website_login", "avb"],
    ["u-key", "api_key", "avb"],
    ["u-legacy", "api_key", "cms"],
  ]);
  assert.equal(rows[0].origin, "https://dummy.example");
  assert.equal(rows[1].env, "DUMMY_API_KEY");

  const groups = access.groupRemoteVaultExportItems(rows);
  assert.deepEqual(groups.map((g) => [g.kind, g.items.length]), [
    ["website_login", 1],
    ["api_key", 2],
  ]);
  assert.match(groups[0].label, /Website login/);
  assert.match(groups[1].label, /API key/);

  const batch = access.remoteVaultRowToBatchItem(rows[0]);
  assert.equal(batch.kind, "website_login");
  assert.equal(batch.bundle, "avb");
  assert.equal(batch.origin, "https://dummy.example");
  assert.equal(batch.slug, "dummy-login-password");

  assert.deepEqual(access.listRemoteVaultExportItems({ version: 1, items: [] }, { version: 1, items: [] }), []);
});

test("sync export argv/command are exact per kind and attempt parses metadata receipt only", async () => {
  const loginRow = { uuid: "u-login", title: "Dummy Login", kind: "website_login", field: "password", origin: "https://dummy.example", bundle: "avb" };
  const keyRow = { uuid: "u-key", title: "Dummy API Key", kind: "api_key", field: "token", env: "DUMMY_API_KEY", bundle: "avb" };
  const opts = { vaultPath: "~/vaults/primary", binaryPath: "~/dev/enpass-cli/bin/enpass-agent-sync-export" };

  const loginArgv = access.buildSyncExportArgv(loginRow, opts);
  assert.deepEqual(loginArgv.slice(0, 6), [loginArgv[0], "-uuid", "u-login", "-kind", "website-login", "-policy"]);
  assert.equal(loginArgv.includes("-field"), false);
  const keyArgv = access.buildSyncExportArgv(keyRow, opts);
  assert.equal(keyArgv[keyArgv.indexOf("-kind") + 1], "api-key");
  assert.equal(keyArgv[keyArgv.indexOf("-field") + 1], "token");
  assert.match(access.buildSyncExportCommand(loginRow, opts), /enpass-agent-sync-export -uuid u-login -kind website-login/);
  assert.throws(() => access.buildSyncExportArgv({ ...loginRow, bundle: "cms" }, opts), /\.avb/);
  assert.throws(() => access.buildSyncExportArgv(loginRow, {}), /Vault path/);

  const receipt = JSON.stringify({
    real_mode: true,
    export: {
      bundle_id: "website-login-abc123",
      bundle_path: "/tmp/dummy/website-login-abc123.avb",
      manifest_path: "/tmp/dummy/website-login-abc123.manifest.json",
      revocations_path: "/tmp/dummy/website-login-abc123.revocations.json",
    },
  });
  const ok = await access.attemptSyncBundleExport(loginRow, { ...opts, runner: async () => ({ status: 0, stdout: receipt }) });
  assert.equal(ok.ok, true);
  assert.equal(ok.bundleID, "website-login-abc123");
  assert.equal(ok.message.includes("dummy-password"), false);

  const failed = await access.attemptSyncBundleExport(loginRow, {
    ...opts,
    runner: async () => ({ status: 2, stderr: "Touch ID unlock denied (dummy)" }),
  });
  assert.equal(failed.ok, false);
  assert.match(failed.message, /Nothing was synced for this item/);
  assert.match(failed.message, /ENPASS_AGENT_ENABLE_REAL_SYNC=1 .*enpass-agent-sync-export -uuid u-login/);

  const badReceipt = await access.attemptSyncBundleExport(loginRow, {
    ...opts,
    runner: async () => ({ status: 0, stdout: JSON.stringify({ real_mode: false, export: {} }) }),
  });
  assert.equal(badReceipt.ok, false);
  assert.match(badReceipt.message, /did not confirm a real-mode bundle/);
});
