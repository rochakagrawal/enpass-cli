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
