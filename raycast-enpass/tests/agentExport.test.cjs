/* eslint-disable @typescript-eslint/no-var-requires */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { spawnSync } = require("child_process");

const core = require("../.test-build/agentExportCore.js");

const OPENSSL =
  process.env.OPENSSL_PATH ||
  (fs.existsSync("/opt/homebrew/bin/openssl") ? "/opt/homebrew/bin/openssl" : "/usr/bin/openssl");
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

const sync = require("../.test-build/agentSyncCore.js");

class LocalFakeTransport {
  constructor(rootDir) {
    this.rootDir = rootDir;
    this.calls = [];
    this.failConnect = false;
    this.failUpload = false;
    this.failDelete = false;
  }

  async testConnection() {
    this.calls.push(["testConnection"]);
    if (this.failConnect) throw new Error("simulated unreachable host");
  }

  async ensureRemoteDir() {
    this.calls.push(["ensureRemoteDir"]);
    if (this.failConnect) throw new Error("simulated unreachable host");
    fs.mkdirSync(this.rootDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(this.rootDir, 0o700);
  }

  async uploadFile(localPath, remoteFileName) {
    this.calls.push(["uploadFile", remoteFileName]);
    if (this.failConnect || this.failUpload) throw new Error("simulated upload failure");
    const dest = path.join(this.rootDir, remoteFileName);
    const tmp = path.join(this.rootDir, `.${remoteFileName}.tmp`);
    fs.copyFileSync(localPath, tmp);
    fs.chmodSync(tmp, 0o600);
    fs.renameSync(tmp, dest);
  }

  async deleteFile(remoteFileName) {
    this.calls.push(["deleteFile", remoteFileName]);
    if (this.failConnect || this.failDelete) throw new Error("simulated delete failure");
    const target = path.join(this.rootDir, remoteFileName);
    if (fs.existsSync(target)) fs.unlinkSync(target);
  }

  async fetchFile(remoteFileName) {
    this.calls.push(["fetchFile", remoteFileName]);
    if (this.failConnect) throw new Error("simulated unreachable host");
    return fs.readFileSync(path.join(this.rootDir, remoteFileName));
  }
}

function validSyncConfig(overrides = {}) {
  return {
    enabled: true,
    syncAfterExport: true,
    host: "quantumready-opencode.tailnet.ts.net",
    user: "ubuntu",
    port: 22,
    remoteDir: "/home/ubuntu/.agent-vault",
    identityFile: "",
    ...overrides,
  };
}

test("sync config validation rejects injection and applies defaults", () => {
  const parsed = sync.parseSyncConfig({
    remoteSyncEnabled: true,
    syncAfterExport: true,
    remoteHost: "quantumready-opencode.tailnet.ts.net",
    remoteUser: "ubuntu",
    remotePort: "2222",
    remoteDir: "/home/ubuntu/.agent-vault/",
    sshIdentityFile: "~/.ssh/amazon_lightsail",
  });
  assert.equal(parsed.errors.length, 0);
  assert.equal(parsed.configured, true);
  assert.equal(parsed.config.port, 2222);
  assert.equal(parsed.config.remoteDir, "/home/ubuntu/.agent-vault");
  assert.equal(parsed.config.identityFile, path.join(process.env.HOME, ".ssh/amazon_lightsail"));

  const defaults = sync.parseSyncConfig({});
  assert.equal(defaults.config.enabled, false);
  assert.equal(defaults.config.syncAfterExport, true);
  assert.equal(defaults.config.user, "ubuntu");
  assert.equal(defaults.config.port, 22);
  assert.equal(defaults.config.remoteDir, "/home/ubuntu/.agent-vault");
  assert.ok(defaults.errors.length > 0);

  const badHosts = [
    "evil;rm -rf /",
    "-oProxyCommand=id",
    "user@host",
    "host name",
    "host$(id)",
    "host`id`",
    "host\nnext",
    'host"x',
    "host..evil",
  ];
  for (const host of badHosts) {
    const p = sync.parseSyncConfig({
      remoteHost: host,
      remoteUser: "ubuntu",
      remotePort: "22",
      remoteDir: "/home/ubuntu/.agent-vault",
    });
    assert.ok(p.errors.length > 0, `host accepted: ${host}`);
    assert.throws(() => sync.buildSshArgv(p.config, "true"));
  }
  for (const user of ["root;id", "-root", "Root", "bad user", "$(id)"]) {
    const p = sync.parseSyncConfig({
      remoteHost: "lightsail",
      remoteUser: user,
      remotePort: "22",
      remoteDir: "/home/ubuntu/.agent-vault",
    });
    assert.ok(p.errors.length > 0, `user accepted: ${user}`);
  }
  for (const port of ["22;id", "0", "65536", "abc", "22 33"]) {
    const p = sync.parseSyncConfig({
      remoteHost: "lightsail",
      remoteUser: "ubuntu",
      remotePort: port,
      remoteDir: "/home/ubuntu/.agent-vault",
    });
    assert.ok(p.errors.length > 0, `port accepted: ${port}`);
  }
  for (const dir of [
    "/home/ubuntu/.agent-vault/../x",
    "/home/ubuntu/.agent-vault;rm",
    "/home/ubuntu/.agent-vault $(id)",
    "relative/path",
    "/home//ubuntu",
    "/",
    "/home/ubuntu/`id`",
  ]) {
    const p = sync.parseSyncConfig({
      remoteHost: "lightsail",
      remoteUser: "ubuntu",
      remotePort: "22",
      remoteDir: dir,
    });
    assert.ok(p.errors.length > 0, `dir accepted: ${dir}`);
  }
  for (const identity of ["~/.ssh/key;id", "~/.ssh/key\nx", "relative/key", "~/.ssh/../key"]) {
    const p = sync.parseSyncConfig({
      remoteHost: "lightsail",
      remoteUser: "ubuntu",
      remotePort: "22",
      remoteDir: "/home/ubuntu/.agent-vault",
      sshIdentityFile: identity,
    });
    assert.ok(p.errors.length > 0, `identity accepted: ${identity}`);
  }
});

test("SshTransport builds argv arrays safely and uses mock runner", async () => {
  const dir = mkTemp();
  const { certPath } = makeDummyCert(dir);
  const certBytes = fs.readFileSync(certPath);
  const config = validSyncConfig({
    port: 2222,
    identityFile: path.join(process.env.HOME, ".ssh/amazon_lightsail"),
  });
  const argv = sync.buildSshArgv(config, "true");
  assert.equal(argv[0], "/usr/bin/ssh");
  assert.ok(argv.includes("BatchMode=yes"));
  assert.ok(argv.includes("ConnectTimeout=10"));
  assert.ok(argv.includes("StrictHostKeyChecking=accept-new"));
  assert.equal(argv[argv.indexOf("-p") + 1], "2222");
  assert.equal(argv[argv.indexOf("-l") + 1], "ubuntu");
  assert.equal(argv[argv.indexOf("-i") + 1], config.identityFile);
  assert.deepEqual(argv.slice(-2), [config.host, "true"]);

  const calls = [];
  const runner = async (args, options) => {
    calls.push({ args: [...args], input: options && options.input });
    const command = args[args.length - 1];
    return {
      status: 0,
      stdout: command.startsWith("cat ") ? certBytes : Buffer.alloc(0),
      stderr: "",
    };
  };
  const localFile = path.join(dir, "dummy-api-password.cms");
  const payload = Buffer.from("dummy-ciphertext-only-bytes");
  fs.writeFileSync(localFile, payload, { mode: 0o600 });
  const transport = new sync.SshTransport(config, runner);

  await transport.testConnection();
  await transport.ensureRemoteDir();
  await transport.uploadFile(localFile, "dummy-api-password.cms");
  await transport.deleteFile("dummy-api-password.cms");
  const fetched = await transport.fetchFile("vault.crt");
  assert.equal(fetched.equals(certBytes), true);

  assert.equal(calls.length, 5);
  for (const call of calls) assert.equal(call.args[0], "/usr/bin/ssh");
  assert.ok(calls[1].args[calls[1].args.length - 1].includes("mkdir -p"));
  assert.ok(calls[1].args[calls[1].args.length - 1].includes("chmod 700"));
  const uploadCommand = calls[2].args[calls[2].args.length - 1];
  assert.ok(uploadCommand.includes("cat >"));
  assert.ok(uploadCommand.includes("chmod 600"));
  assert.ok(uploadCommand.includes("mv -f"));
  assert.ok(uploadCommand.includes("dummy-api-password.cms"));
  assert.equal(calls[2].input.equals(payload), true);
  assert.equal(JSON.stringify(calls[2].args).includes("dummy-ciphertext-only-bytes"), false);
  assert.ok(calls[3].args[calls[3].args.length - 1].includes("rm -f"));
  assert.ok(calls[4].args[calls[4].args.length - 1].includes("vault.crt"));
  await assert.rejects(() => transport.fetchFile("vault.key"), /Only the public vault.crt/);

  // Injection config must fail before invoking the runner.
  const before = calls.length;
  const badConfig = validSyncConfig({ host: "evil;rm -rf /" });
  const badTransport = new sync.SshTransport(badConfig, runner);
  await assert.rejects(() => badTransport.testConnection(), /Invalid remote sync config/);
  assert.equal(calls.length, before);
});

test("dummy encrypted export syncs to fake remote and revoke deletes local+remote", async () => {
  const dir = mkTemp();
  const { certPath, keyPath } = makeDummyCert(dir);
  const exportDir = path.join(dir, "local");
  const policyPath = path.join(exportDir, "policy.json");
  const manifestPath = path.join(exportDir, "exported.json");
  const statePath = path.join(exportDir, "sync-state.json");
  core.savePolicy(policyPath, {
    version: 1,
    items: [
      {
        item_uuid: "u1",
        title: "Dummy API",
        field: "password",
        env: "DUMMY_API_KEY",
        allowed_commands: ["/opt/homebrew/bin/python3"],
        timeout_seconds: 30,
      },
    ],
  });
  const secret = "dummy-sync-secret-value";
  const exported = await core.exportOptedInItems({
    policyPath,
    manifestPath,
    exportDir,
    certPath,
    opensslPath: OPENSSL,
    agent: AGENT,
    destination: DESTINATION,
    reason: REASON,
    approve: async () => ({ approved: true }),
    loadSecrets: async () => new Map([[core.secretKey("u1", "password"), secret]]),
  });
  const cmsFile = `${exported.exported[0].slug}.cms`;
  const config = validSyncConfig();
  const remoteDir = path.join(dir, "remote");
  const fake = new LocalFakeTransport(remoteDir);

  const dry = sync.dryRunSync({ config, exportDir, manifestPath, statePath });
  assert.deepEqual(dry.uploads, [`/home/ubuntu/.agent-vault/${cmsFile}`, "/home/ubuntu/.agent-vault/exported.json"]);
  assert.deepEqual(dry.deletes, []);
  assert.equal(fake.calls.length, 0);
  assert.equal(fs.existsSync(remoteDir), false);

  const result = await sync.syncNow({
    config,
    transport: fake,
    exportDir,
    manifestPath,
    statePath,
    now: () => new Date("2026-12-24T09:00:00.000Z"),
  });
  assert.equal(result.ok, true);
  assert.deepEqual(result.uploaded, [cmsFile, "exported.json"]);
  assert.deepEqual(result.deleted, []);
  assert.equal(result.pendingDeletes.length, 0);
  assert.equal(fs.statSync(remoteDir).mode & 0o777, 0o700);
  assert.equal(fs.statSync(path.join(remoteDir, cmsFile)).mode & 0o777, 0o600);
  assert.equal(fs.statSync(path.join(remoteDir, "exported.json")).mode & 0o777, 0o600);
  assert.equal(
    fs.readFileSync(path.join(remoteDir, cmsFile)).equals(fs.readFileSync(path.join(exportDir, cmsFile))),
    true,
  );
  assert.deepEqual(
    JSON.parse(fs.readFileSync(path.join(remoteDir, "exported.json"), "utf8")),
    core.loadManifest(manifestPath),
  );
  assert.equal(decryptCms(path.join(remoteDir, cmsFile), keyPath), secret);
  assert.equal(fs.statSync(statePath).mode & 0o777, 0o600);
  const stateText = fs.readFileSync(statePath, "utf8");
  assert.equal(stateText.includes(secret), false);
  for (const name of fs.readdirSync(remoteDir)) {
    const bytes = fs.readFileSync(path.join(remoteDir, name));
    assert.equal(bytes.includes(Buffer.from(secret)), false, `plaintext leaked into remote ${name}`);
  }

  const revoked = await sync.revokeExportWithSync({
    manifestPath,
    exportDir,
    slug: exported.exported[0].slug,
    statePath,
    sync: { config, transport: fake },
  });
  assert.equal(revoked.remoteDeleted, true);
  assert.equal(revoked.pendingRemoteDelete, false);
  assert.equal(fs.existsSync(path.join(exportDir, cmsFile)), false);
  assert.equal(fs.existsSync(path.join(remoteDir, cmsFile)), false);
  assert.equal(core.loadManifest(manifestPath).exports.length, 0);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(remoteDir, "exported.json"), "utf8")).exports, []);
  assert.equal(sync.loadSyncState(statePath).pending_deletes.length, 0);
});

test("revoke records pending remote delete when unreachable and Sync Now retries", async () => {
  const dir = mkTemp();
  const { certPath } = makeDummyCert(dir);
  const exportDir = path.join(dir, "local");
  const policyPath = path.join(exportDir, "policy.json");
  const manifestPath = path.join(exportDir, "exported.json");
  const statePath = path.join(exportDir, "sync-state.json");
  core.savePolicy(policyPath, {
    version: 1,
    items: [
      {
        item_uuid: "u1",
        title: "Dummy API",
        field: "password",
        env: "DUMMY_API_KEY",
        allowed_commands: ["/opt/homebrew/bin/python3"],
        timeout_seconds: 30,
      },
    ],
  });
  const secret = "dummy-pending-revoke-secret";
  const exported = await core.exportOptedInItems({
    policyPath,
    manifestPath,
    exportDir,
    certPath,
    opensslPath: OPENSSL,
    agent: AGENT,
    destination: DESTINATION,
    reason: REASON,
    approve: async () => ({ approved: true }),
    loadSecrets: async () => new Map([[core.secretKey("u1", "password"), secret]]),
  });
  const cmsFile = `${exported.exported[0].slug}.cms`;
  const config = validSyncConfig();
  const remoteDir = path.join(dir, "remote");
  const fake = new LocalFakeTransport(remoteDir);
  const first = await sync.syncNow({ config, transport: fake, exportDir, manifestPath, statePath });
  assert.equal(first.ok, true);
  assert.equal(fs.existsSync(path.join(remoteDir, cmsFile)), true);

  fake.failConnect = true;
  const revoked = await sync.revokeExportWithSync({
    manifestPath,
    exportDir,
    slug: exported.exported[0].slug,
    statePath,
    sync: { config, transport: fake },
    now: () => new Date("2026-12-24T09:10:00.000Z"),
  });
  assert.equal(revoked.remoteDeleted, false);
  assert.equal(revoked.pendingRemoteDelete, true);
  assert.ok(revoked.syncError);
  assert.equal(fs.existsSync(path.join(exportDir, cmsFile)), false);
  assert.equal(fs.existsSync(path.join(remoteDir, cmsFile)), true);
  assert.equal(core.loadManifest(manifestPath).exports.length, 0);
  const pendingState = sync.loadSyncState(statePath);
  assert.equal(pendingState.pending_deletes.length, 1);
  assert.equal(pendingState.pending_deletes[0].file, cmsFile);
  assert.equal(fs.readFileSync(statePath, "utf8").includes(secret), false);

  const dryPending = sync.dryRunSync({ config, exportDir, manifestPath, statePath });
  assert.deepEqual(dryPending.deletes, [`/home/ubuntu/.agent-vault/${cmsFile}`]);
  assert.deepEqual(dryPending.uploads, ["/home/ubuntu/.agent-vault/exported.json"]);
  assert.equal(fs.existsSync(path.join(remoteDir, cmsFile)), true);

  fake.failConnect = false;
  const retry = await sync.syncNow({
    config,
    transport: fake,
    exportDir,
    manifestPath,
    statePath,
    now: () => new Date("2026-12-24T09:11:00.000Z"),
  });
  assert.equal(retry.ok, true);
  assert.deepEqual(retry.deleted, [cmsFile]);
  assert.deepEqual(retry.uploaded, ["exported.json"]);
  assert.equal(retry.pendingDeletes.length, 0);
  assert.equal(fs.existsSync(path.join(remoteDir, cmsFile)), false);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(remoteDir, "exported.json"), "utf8")).exports, []);
  assert.equal(sync.loadSyncState(statePath).pending_deletes.length, 0);
});

test("Fetch Vault Certificate copies only public cert and rejects private key", async () => {
  const dir = mkTemp();
  const { certPath, keyPath } = makeDummyCert(dir);
  const remoteDir = path.join(dir, "remote");
  fs.mkdirSync(remoteDir);
  fs.copyFileSync(certPath, path.join(remoteDir, "vault.crt"));
  fs.copyFileSync(keyPath, path.join(remoteDir, "vault.key"));
  const fake = new LocalFakeTransport(remoteDir);
  const localCert = path.join(dir, "fetched", "vault.crt");
  const result = await sync.fetchVaultCertificate({
    config: validSyncConfig(),
    transport: fake,
    localCertPath: localCert,
  });
  assert.equal(result.localPath, localCert);
  assert.match(result.fingerprint, /^SHA256:/);
  assert.equal(result.fingerprint, core.certFingerprint(certPath));
  assert.equal(fs.existsSync(localCert), true);
  assert.equal(fs.existsSync(path.join(dir, "fetched", "vault.key")), false);
  assert.equal(fs.readFileSync(localCert, "utf8"), fs.readFileSync(certPath, "utf8"));

  // A private key masquerading as vault.crt is rejected and not written.
  fs.writeFileSync(path.join(remoteDir, "vault.crt"), fs.readFileSync(keyPath));
  const badTarget = path.join(dir, "bad", "vault.crt");
  await assert.rejects(
    () =>
      sync.fetchVaultCertificate({
        config: validSyncConfig(),
        transport: fake,
        localCertPath: badTarget,
      }),
    /not a public certificate/,
  );
  assert.equal(fs.existsSync(badTarget), false);
});

test("deeplink construction: plain and auto-export contexts are exact and safe", () => {
  const plain = core.buildAgentExportDeeplink();
  assert.equal(plain, "raycast://extensions/rochakagrawal/enpass-secrets/agent-export");
  assert.equal(core.buildAgentExportDeeplink({ autoExport: false }), plain);

  const auto = core.buildAgentExportDeeplink({ autoExport: true });
  assert.ok(auto.startsWith(`${plain}?context=`));
  const context = JSON.parse(decodeURIComponent(auto.slice(`${plain}?context=`.length)));
  assert.deepEqual(context, { action: "export-opted-in" });
  // No shell/url surprises may sneak into the deeplink the trigger script opens.
  assert.match(auto, /^raycast:\/\/extensions\/[a-z0-9-]+\/[a-z0-9-]+\/[a-z0-9-]+(\?context=%7B.*%7D)?$/);
  assert.equal(auto.includes("'"), false);
  assert.equal(auto.includes(" "), false);
  assert.equal(auto.includes(";"), false);
});

test("launch context parser honors only the exact export action", () => {
  assert.equal(core.remoteVaultExportActionFromLaunchContext({ action: "export-opted-in" }), "export-opted-in");
  assert.equal(core.remoteVaultExportActionFromLaunchContext({ action: "export-opted-in", extra: 1 }), "export-opted-in");
  for (const bad of [undefined, null, "export-opted-in", 42, [], {}, { action: "other" }, { action: 1 }, { Action: "export-opted-in" }]) {
    assert.equal(core.remoteVaultExportActionFromLaunchContext(bad), undefined, `accepted ${JSON.stringify(bad)}`);
  }
});

test("unified batch payload: empty refuses; avb rows keep kind/origin/bundle", () => {
  assert.throws(
    () => core.buildBatchApprovalPayload({ agent: AGENT, destination: DESTINATION, reason: REASON, certFingerprint: "SHA256:abc", items: [] }),
    /At least one/,
  );
  const payload = core.buildBatchApprovalPayload({
    agent: AGENT,
    destination: DESTINATION,
    reason: REASON,
    certFingerprint: "SHA256:abc",
    items: [
      {
        slug: "dummy-login-password",
        item_uuid: "u-login",
        title: "Dummy Login",
        field: "password",
        env: "",
        allowed_commands: [],
        timeout_seconds: 0,
        kind: "website_login",
        origin: "https://dummy.example",
        bundle: "avb",
      },
    ],
  });
  assert.equal(payload.items[0].kind, "website_login");
  assert.equal(payload.items[0].origin, "https://dummy.example");
  assert.equal(payload.items[0].bundle, "avb");
});

test("unified export: one approval lists .cms + .avb rows; denial reads no secrets", async () => {
  const dir = mkTemp();
  const { certPath } = makeDummyCert(dir);
  const exportDir = path.join(dir, "out");
  const policyPath = path.join(exportDir, "policy.json");
  const manifestPath = path.join(exportDir, "exported.json");
  core.savePolicy(policyPath, {
    version: 1,
    items: [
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
        title: "Skipped overlap item",
        field: "password",
        env: "OVERLAP_KEY",
        allowed_commands: ["python3"],
        timeout_seconds: 30,
      },
    ],
  });
  const avbRow = {
    slug: "dummy-login-password",
    item_uuid: "u-login",
    title: "Dummy Login",
    field: "password",
    env: "",
    allowed_commands: [],
    timeout_seconds: 0,
    kind: "website_login",
    origin: "https://dummy.example",
    bundle: "avb",
  };

  // Denied: one approval call, no secret load, no files.
  let deniedLoads = 0;
  const denied = await core.exportOptedInItems({
    policyPath,
    manifestPath,
    exportDir,
    certPath,
    opensslPath: OPENSSL,
    agent: AGENT,
    destination: DESTINATION,
    reason: REASON,
    approve: async () => ({ approved: false, reason: "denied by Rochak (dummy)" }),
    additionalApprovalItems: [avbRow],
    loadSecrets: async () => {
      deniedLoads++;
      return new Map();
    },
  });
  assert.equal(denied.approved, false);
  assert.equal(deniedLoads, 0);
  assert.equal(fs.existsSync(manifestPath), false);

  // Approved with onlyItemKeys: the overlapping legacy row is NOT also .cms-exported.
  let payload;
  let loaded;
  const result = await core.exportOptedInItems({
    policyPath,
    manifestPath,
    exportDir,
    certPath,
    opensslPath: OPENSSL,
    agent: AGENT,
    destination: DESTINATION,
    reason: REASON,
    approve: async (p) => {
      payload = p;
      return { approved: true };
    },
    additionalApprovalItems: [avbRow],
    onlyItemKeys: [core.secretKey("u1", "password")],
    loadSecrets: async (optedIn) => {
      loaded = optedIn;
      return new Map([[core.secretKey("u1", "password"), "dummy-secret"]]);
    },
  });
  assert.equal(result.approved, true);
  assert.equal(result.exported.length, 1);
  assert.deepEqual(loaded.map((i) => i.item_uuid), ["u1"]);
  const byKind = Object.fromEntries(payload.items.map((i) => [i.kind, i]));
  assert.equal(payload.items.length, 2, "one approval window lists both kinds");
  assert.equal(byKind.api_key.bundle, "cms");
  assert.equal(byKind.website_login.bundle, "avb");
  assert.equal(byKind.website_login.origin, "https://dummy.example");
  assert.equal(fs.existsSync(path.join(exportDir, "airlabs-api-key-password.cms")), true);
  assert.equal(fs.readdirSync(exportDir).filter((f) => f.endsWith(".avb")).length, 0, ".avb sealing is the Go exporter leg, not .cms");
});

test("sync asset names accept .avb sets and syncAvbBundle uploads names only", async () => {
  for (const ok of [
    "website-login-abc123.avb",
    "website-login-abc123.manifest.json",
    "website-login-abc123.revocations.json",
    "api-key-def456.avb",
    "issuer-public-key.hex",
    "airlabs-api-key-password.cms",
  ]) {
    sync.validateRemoteAssetName(ok);
  }
  for (const bad of ["../evil.avb", "evil.avb", "TWICE.avb", "x.manifest.json.bak", "issuer-public-key.hex.bak", "a b.avb"]) {
    assert.throws(() => sync.validateRemoteAssetName(bad), /Invalid remote asset name/, `accepted ${bad}`);
  }

  const dir = mkTemp();
  const outDir = path.join(dir, "mac-sync-export");
  fs.mkdirSync(outDir, { recursive: true });
  for (const name of ["website-login-abc123.avb", "website-login-abc123.manifest.json", "website-login-abc123.revocations.json", "issuer-public-key.hex"]) {
    fs.writeFileSync(path.join(outDir, name), "dummy-metadata");
  }
  const uploaded = [];
  const transport = {
    testConnection: async () => {},
    ensureRemoteDir: async () => {},
    uploadFile: async (localPath, remoteFileName) => {
      uploaded.push(remoteFileName);
      assert.equal(fs.existsSync(localPath), true);
    },
    deleteFile: async () => {},
    fetchFile: async () => Buffer.alloc(0),
  };
  const config = {
    enabled: true,
    syncAfterExport: true,
    host: "dummy-mac.tailnet.ts.net",
    user: "ubuntu",
    port: 22,
    remoteDir: "/home/ubuntu/.agent-vault/sync",
    identityFile: "",
  };
  const ok = await sync.syncAvbBundle({ config, transport, outDir, bundleID: "website-login-abc123" });
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.uploaded, [
    "website-login-abc123.avb",
    "website-login-abc123.manifest.json",
    "website-login-abc123.revocations.json",
    "issuer-public-key.hex",
  ]);
  const bad = await sync.syncAvbBundle({ config, transport, outDir, bundleID: "../evil" });
  assert.equal(bad.ok, false);
  assert.match(bad.error, /Invalid sync bundle id/);
});
