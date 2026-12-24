/* eslint-disable @typescript-eslint/no-var-requires */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { spawnSync } = require("child_process");

const core = require("../.test-build/agentExportCore.js");

const OPENSSL = "/opt/homebrew/bin/openssl";
const AGENT = "Muse VM/Lightsail";
const DESTINATION = "Lightsail /home/ubuntu/.agent-vault/*.cms";
const REASON = "Opt-in Enpass export for Muse VM/Lightsail";

function mkTemp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "agent-export-test-"));
}

function makeDummyCert(dir) {
  const certPath = path.join(dir, "vault.crt");
  const keyPath = path.join(dir, "vault.key");
  const result = spawnSync(
    OPENSSL,
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-subj",
      "/CN=dummy-agent-vault-test",
    ],
    { encoding: "utf8", stdio: "pipe" },
  );
  assert.equal(result.status, 0, "failed to create dummy test certificate");
  return { certPath, keyPath };
}

function decryptCms(cmsPath, keyPath) {
  const result = spawnSync(OPENSSL, ["cms", "-decrypt", "-inform", "DER", "-inkey", keyPath, "-in", cmsPath], {
    encoding: "utf8",
    maxBuffer: 4 * 1024 * 1024,
  });
  assert.equal(result.status, 0, "openssl CMS decrypt failed");
  return result.stdout;
}

test("default deny: missing policy is empty and export refuses without approval", async () => {
  const dir = mkTemp();
  const policyPath = path.join(dir, "policy.json");
  const manifestPath = path.join(dir, "exported.json");
  assert.deepEqual(core.loadPolicy(policyPath), { version: 1, items: [] });
  let approveCalls = 0;
  await assert.rejects(
    () =>
      core.exportOptedInItems({
        policyPath,
        manifestPath,
        exportDir: dir,
        certPath: path.join(dir, "missing.crt"),
        agent: AGENT,
        destination: DESTINATION,
        reason: REASON,
        approve: async () => {
          approveCalls++;
          return { approved: true };
        },
        loadSecrets: async () => {
          throw new Error("must not read secrets");
        },
      }),
    /No fields are opted in/,
  );
  assert.equal(approveCalls, 0);
  assert.equal(fs.existsSync(manifestPath), false);
});

test("policy persistence is metadata-only, 0600, and validates env/commands/timeout", () => {
  const dir = mkTemp();
  const policyPath = path.join(dir, "policy.json");
  const entry = {
    item_uuid: "u1",
    title: "Airlabs API key",
    field: "password",
    env: "AIRLABS_API_KEY",
    allowed_commands: ["/opt/homebrew/bin/python3"],
    timeout_seconds: 30,
  };
  const saved = core.savePolicy(policyPath, { version: 1, items: [entry] });
  assert.deepEqual(core.loadPolicy(policyPath), saved);
  assert.equal(fs.statSync(policyPath).mode & 0o777, 0o600);
  const text = fs.readFileSync(policyPath, "utf8");
  assert.equal(text.includes("dummy-secret"), false);
  assert.ok(text.includes("AIRLABS_API_KEY"));

  assert.throws(
    () => core.savePolicy(policyPath, { version: 1, items: [{ ...entry, env: "MASTERPW" }] }),
    /forbidden|Env var/,
  );
  assert.throws(() => core.savePolicy(policyPath, { version: 1, items: [{ ...entry, env: "lower_case" }] }), /Env var/);
  assert.throws(
    () => core.savePolicy(policyPath, { version: 1, items: [{ ...entry, timeout_seconds: 0 }] }),
    /Timeout/,
  );
  assert.throws(
    () => core.savePolicy(policyPath, { version: 1, items: [{ ...entry, allowed_commands: [] }] }),
    /allowed command/i,
  );

  fs.writeFileSync(policyPath, "{not-json");
  assert.throws(() => core.loadPolicy(policyPath), /not valid JSON/);
});

test("slug, env, timeout and command validation", () => {
  assert.equal(core.isValidSlug("airlabs-api-key-password"), true);
  assert.equal(core.isValidSlug("../evil"), false);
  assert.equal(core.isValidSlug("Air Labs"), false);
  assert.equal(core.isValidSlug("a_b"), false);
  assert.equal(core.makeSlug("Airlabs API key", "password"), "airlabs-api-key-password");

  assert.equal(core.isValidEnvName("AIRLABS_API_KEY"), true);
  assert.equal(core.isValidEnvName("airlabs_key"), false);
  assert.equal(core.isValidEnvName("1SECRET"), false);
  assert.equal(core.isValidEnvName("MASTERPW"), false);
  assert.equal(core.isValidEnvName("ENP_PIN"), false);
  assert.equal(core.isValidEnvName("ENP_PIN_PEPPER"), false);
  assert.equal(core.defaultEnvName("Airlabs API key", "password"), "AIRLABS_API_KEY");
  assert.equal(core.defaultEnvName("Dummy API", "password"), "DUMMY_API_PASSWORD");
  assert.match(core.envValidationError("ENP_PIN"), /forbidden/);

  assert.equal(core.timeoutValidationError(30), null);
  assert.notEqual(core.timeoutValidationError(0), null);
  assert.notEqual(core.timeoutValidationError(3601), null);
  assert.notEqual(core.timeoutValidationError(1.5), null);

  assert.equal(core.allowedCommandsValidationError(["/opt/homebrew/bin/python3"]), null);
  assert.notEqual(core.allowedCommandsValidationError([]), null);
  assert.notEqual(core.allowedCommandsValidationError(["bad\ncommand"]), null);
  assert.deepEqual(core.normalizeAllowedCommands("python3,\n/opt/homebrew/bin/python3\n"), [
    "python3",
    "/opt/homebrew/bin/python3",
  ]);
});

test("dummy CMS encrypt/decrypt roundtrip leaves no plaintext in files", () => {
  const dir = mkTemp();
  const { certPath, keyPath } = makeDummyCert(dir);
  const fingerprint = core.certFingerprint(certPath);
  assert.match(fingerprint, /^SHA256:/);
  assert.equal(fingerprint, `SHA256:${new crypto.X509Certificate(fs.readFileSync(certPath)).fingerprint256}`);

  const plaintext = "dummy-roundtrip-secret/value +x";
  const cmsPath = path.join(dir, "dummy-api-password.cms");
  core.encryptWithCert({ plaintext, certPath, outPath: cmsPath, opensslPath: OPENSSL });
  assert.equal(fs.statSync(cmsPath).mode & 0o777, 0o600);
  assert.equal(decryptCms(cmsPath, keyPath), plaintext);
  for (const file of fs.readdirSync(dir)) {
    const bytes = fs.readFileSync(path.join(dir, file));
    assert.equal(bytes.includes(Buffer.from(plaintext)), false, `plaintext leaked into ${file}`);
  }
});

test("one-approver-call batch exports only opted-in items, masks audit data, and revokes", async () => {
  const dir = mkTemp();
  const { certPath, keyPath } = makeDummyCert(dir);
  const exportDir = path.join(dir, "out");
  const policyPath = path.join(exportDir, "policy.json");
  const manifestPath = path.join(exportDir, "exported.json");
  const entries = [
    {
      item_uuid: "u1",
      title: "Airlabs API key",
      field: "password",
      env: "AIRLABS_API_KEY",
      allowed_commands: ["/opt/homebrew/bin/python3"],
      timeout_seconds: 30,
    },
    {
      item_uuid: "u2",
      title: "Dummy Token",
      field: "token",
      env: "DUMMY_TOKEN",
      allowed_commands: ["python3"],
      timeout_seconds: 60,
    },
  ];
  core.savePolicy(policyPath, { version: 1, items: entries });

  const secret1 = "dummy-airlabs-secret-value";
  const secret2 = "dummy-second-token-value";
  const secretNotOpted = "dummy-not-opted-secret";
  const events = [];
  let approveCalls = 0;
  let approvePayload;
  let loadedEntries;
  const result = await core.exportOptedInItems({
    policyPath,
    manifestPath,
    exportDir,
    certPath,
    opensslPath: OPENSSL,
    agent: AGENT,
    destination: DESTINATION,
    reason: REASON,
    approve: async (payload) => {
      approveCalls++;
      approvePayload = payload;
      events.push("approve");
      return { approved: true };
    },
    loadSecrets: async (optedIn) => {
      events.push("load");
      loadedEntries = optedIn;
      return new Map([
        [core.secretKey("u1", "password"), secret1],
        [core.secretKey("u2", "token"), secret2],
        [core.secretKey("u-extra", "password"), secretNotOpted],
      ]);
    },
  });

  assert.deepEqual(events, ["approve", "load"]);
  assert.equal(approveCalls, 1);
  assert.equal(approvePayload.agent, AGENT);
  assert.equal(approvePayload.destination, DESTINATION);
  assert.equal(approvePayload.reason, REASON);
  assert.equal(approvePayload.cert_fingerprint, core.certFingerprint(certPath));
  assert.equal(approvePayload.items.length, 2);
  assert.equal(approvePayload.items[0].title, "Airlabs API key");
  assert.equal(approvePayload.items[0].field, "password");
  assert.equal(approvePayload.items[0].env, "AIRLABS_API_KEY");
  assert.equal(approvePayload.items[0].slug, "airlabs-api-key-password");
  assert.equal(loadedEntries.length, 2);

  assert.equal(result.approved, true);
  assert.equal(result.exported.length, 2);
  assert.equal(fs.statSync(exportDir).mode & 0o777, 0o700);
  const byEnv = Object.fromEntries(result.exported.map((item) => [item.env, item]));
  assert.equal(decryptCms(path.join(exportDir, `${byEnv.AIRLABS_API_KEY.slug}.cms`), keyPath), secret1);
  assert.equal(decryptCms(path.join(exportDir, `${byEnv.DUMMY_TOKEN.slug}.cms`), keyPath), secret2);
  for (const file of fs.readdirSync(exportDir)) {
    assert.equal(fs.statSync(path.join(exportDir, file)).mode & 0o777, 0o600, `${file} not 0600`);
  }

  const manifest = core.loadManifest(manifestPath);
  assert.equal(manifest.exports.length, 2);
  assert.equal(manifest.last_export.count, 2);
  assert.equal(manifest.last_export.agent, AGENT);
  for (const item of manifest.exports) {
    for (const key of ["slug", "item", "field", "env", "exported_at", "cert_fingerprint", "file"]) {
      assert.ok(item[key], `manifest missing ${key}`);
    }
  }
  for (const file of fs.readdirSync(exportDir)) {
    const bytes = fs.readFileSync(path.join(exportDir, file));
    for (const secret of [secret1, secret2, secretNotOpted]) {
      assert.equal(bytes.includes(Buffer.from(secret)), false, `secret leaked into ${file}`);
    }
  }

  const revoked = core.revokeExport({ manifestPath, exportDir, slug: byEnv.AIRLABS_API_KEY.slug });
  assert.equal(revoked.remotePath, `/home/ubuntu/.agent-vault/${byEnv.AIRLABS_API_KEY.slug}.cms`);
  assert.equal(fs.existsSync(path.join(exportDir, `${byEnv.AIRLABS_API_KEY.slug}.cms`)), false);
  assert.equal(core.loadManifest(manifestPath).exports.length, 1);

  const beforeFiles = new Set(fs.readdirSync(exportDir));
  let loadCalled = false;
  const denied = await core.exportOptedInItems({
    policyPath,
    manifestPath,
    exportDir,
    certPath,
    opensslPath: OPENSSL,
    agent: AGENT,
    destination: DESTINATION,
    reason: REASON,
    approve: async () => ({ approved: false, reason: "user denied" }),
    loadSecrets: async () => {
      loadCalled = true;
      return new Map();
    },
  });
  assert.equal(denied.approved, false);
  assert.equal(denied.exported.length, 0);
  assert.equal(loadCalled, false);
  assert.deepEqual(new Set(fs.readdirSync(exportDir)), beforeFiles);
});

test("Remote Vault toggle: default deny, metadata-only add defaults, remove, legacy duplicates", () => {
  const dir = mkTemp();
  const policyPath = path.join(dir, "policy.json");
  let policy = core.loadPolicy(policyPath);
  assert.equal(core.isOptedIn(policy, "u1", "password"), false);
  assert.equal(core.findOptIn(policy, "u1", "password"), undefined);

  const input = { item_uuid: "u1", title: "Airlabs API key", field: "password" };
  const added = core.toggleOptIn(policy, input);
  assert.equal(added.action, "added");
  assert.equal(added.entry.env, "AIRLABS_API_KEY");
  assert.equal(added.entry.title, "Airlabs API key");
  assert.equal(added.entry.field, "password");
  assert.deepEqual(added.entry.allowed_commands, ["/opt/homebrew/bin/python3"]);
  assert.equal(added.entry.timeout_seconds, 30);
  assert.equal(core.isOptedIn(added.policy, "u1", "password"), true);

  policy = core.savePolicy(policyPath, added.policy);
  assert.equal(fs.statSync(policyPath).mode & 0o777, 0o600);
  const raw = fs.readFileSync(policyPath, "utf8");
  assert.equal(raw.includes("dummy-secret"), false);
  assert.deepEqual(Object.keys(policy.items[0]).sort(), [
    "allowed_commands",
    "env",
    "field",
    "item_uuid",
    "timeout_seconds",
    "title",
  ]);

  const removed = core.toggleOptIn(policy, input);
  assert.equal(removed.action, "removed");
  assert.equal(removed.policy.items.length, 0);
  policy = core.savePolicy(policyPath, removed.policy);
  assert.equal(core.isOptedIn(core.loadPolicy(policyPath), "u1", "password"), false);

  // Legacy duplicate entries for the same item+field are removed together.
  const duplicatePolicy = {
    version: 1,
    items: [{ ...added.entry }, { ...added.entry, env: "AIRLABS_API_KEY_OLD" }],
  };
  const dupRemoved = core.toggleOptIn(duplicatePolicy, input);
  assert.equal(dupRemoved.action, "removed");
  assert.equal(dupRemoved.removedCount, 2);
  assert.equal(dupRemoved.policy.items.length, 0);
  const dupReadded = core.addOptIn(duplicatePolicy, input);
  assert.equal(dupReadded.policy.items.length, 1);
  assert.equal(dupReadded.entry.env, "AIRLABS_API_KEY");
});

test("Remote Vault env and slug collisions never overwrite another opt-in", async () => {
  let policy = { version: 1, items: [] };
  const first = core.addOptIn(policy, { item_uuid: "u1", title: "Airlabs API key", field: "password" });
  assert.equal(first.entry.env, "AIRLABS_API_KEY");
  const second = core.addOptIn(first.policy, { item_uuid: "u2", title: "Airlabs API key", field: "password" });
  assert.equal(second.entry.env, "AIRLABS_API_KEY_2");
  assert.equal(second.policy.items.length, 2);
  const third = core.addOptIn(second.policy, { item_uuid: "u3", title: "Airlabs API key", field: "password" });
  assert.equal(third.entry.env, "AIRLABS_API_KEY_3");

  const removed = core.toggleOptIn(third.policy, {
    item_uuid: "u1",
    title: "Airlabs API key",
    field: "password",
  });
  assert.equal(removed.action, "removed");
  assert.equal(removed.policy.items.length, 2);
  assert.equal(core.isOptedIn(removed.policy, "u2", "password"), true);
  assert.equal(core.isOptedIn(removed.policy, "u3", "password"), true);

  // Export derives slugs via makeSlug and suffixes colliding slugs instead of overwriting.
  const dir = mkTemp();
  const { certPath, keyPath } = makeDummyCert(dir);
  const exportDir = path.join(dir, "out");
  const policyPath = path.join(exportDir, "policy.json");
  const manifestPath = path.join(exportDir, "exported.json");
  core.savePolicy(policyPath, removed.policy);
  const result = await core.exportOptedInItems({
    policyPath,
    manifestPath,
    exportDir,
    certPath,
    opensslPath: OPENSSL,
    agent: AGENT,
    destination: DESTINATION,
    reason: REASON,
    approve: async () => ({ approved: true }),
    loadSecrets: async () => {
      const map = new Map();
      map.set(core.secretKey("u2", "password"), "dummy-one");
      map.set(core.secretKey("u3", "password"), "dummy-two");
      return map;
    },
  });
  assert.equal(result.exported.length, 2);
  assert.notEqual(result.exported[0].slug, result.exported[1].slug);
  const byUuid = Object.fromEntries(result.exported.map((item) => [item.item_uuid, item]));
  assert.equal(decryptCms(path.join(exportDir, `${byUuid.u2.slug}.cms`), keyPath), "dummy-one");
  assert.equal(decryptCms(path.join(exportDir, `${byUuid.u3.slug}.cms`), keyPath), "dummy-two");
  for (const item of result.exported) assert.equal(core.isValidSlug(item.slug), true);
});

test("create-form opt-in helper parses UUID and adds password field metadata only", () => {
  const uuid = "11111111-2222-3333-4444-555555555555";
  const output = `time="2026-12-24T08:00:00+07:00" level=info msg="Created entry: Dummy API (UUID: ${uuid})"`;
  assert.equal(core.parseCreatedEntryUuid(output), uuid);
  assert.equal(core.parseCreatedEntryUuid("Created entry: Dummy API"), undefined);

  const dir = mkTemp();
  const policyPath = path.join(dir, "policy.json");
  let policy = core.loadPolicy(policyPath);
  assert.equal(policy.items.length, 0);

  // Unchecked default: no policy write, default deny remains.
  assert.equal(core.isOptedIn(policy, uuid, "password"), false);

  // Checked flow: parse created UUID, add password field with shared defaults.
  const parsed = core.parseCreatedEntryUuid(output);
  assert.ok(parsed);
  const added = core.addOptIn(policy, { item_uuid: parsed, title: "Dummy API", field: "password" });
  policy = core.savePolicy(policyPath, added.policy);
  assert.equal(policy.items.length, 1);
  assert.deepEqual(policy.items[0], {
    item_uuid: uuid,
    title: "Dummy API",
    field: "password",
    env: core.defaultEnvName("Dummy API", "password"),
    allowed_commands: ["/opt/homebrew/bin/python3"],
    timeout_seconds: 30,
  });
  assert.equal(core.fieldIdentifier({ type: "password" }), "password");
  assert.equal(core.fieldIdentifier({ type: "text", label: "API Key" }), "API Key");
  // Missing UUID must not guess/opt in anything.
  assert.equal(core.parseCreatedEntryUuid("Created entry: Dummy API"), undefined);
});
