import { spawnSync, execFile } from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

export const AGENT_EXPORT_VERSION = 1;
export const DEFAULT_AGENT_LABEL = "Muse VM/Lightsail";
export const DEFAULT_LIGHTSAIL_DESTINATION = "Lightsail /home/ubuntu/.agent-vault/*.cms";
export const DEFAULT_EXPORT_REASON = "Opt-in Enpass export for Muse VM/Lightsail";
export const DEFAULT_EXPORT_DIR = "~/.agent-vault";
export const DEFAULT_CERT_PATH = "~/.agent-vault/vault.crt";
export const DEFAULT_OPENSSL_PATH = "/opt/homebrew/bin/openssl";
export const DEFAULT_APPROVAL_HELPER_PATH = "~/dev/enpass-cli/bin/enpass-agent-approval";
export const DEFAULT_OPT_IN_ALLOWED_COMMANDS = ["/opt/homebrew/bin/python3"];
export const DEFAULT_OPT_IN_TIMEOUT_SECONDS = 30;

export const SLUG_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
export const ENV_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;

// Raycast deeplink for this command (package.json author/name + command name).
// Format: raycast://extensions/<author>/<extension>/<command>. Opening it
// only launches the command; the Touch ID batch approval inside still gates
// every export. With autoExport, a launch context asks the command to run
// the export action once loaded, so Rochak sees the approval window listing
// every item and only has to check it and approve Touch ID.
export const AGENT_EXPORT_EXTENSION_AUTHOR = "rochakagrawal";
export const AGENT_EXPORT_EXTENSION_NAME = "enpass-secrets";
export const AGENT_EXPORT_COMMAND_NAME = "agent-export";
export const REMOTE_VAULT_EXPORT_ACTION = "export-opted-in";

const DEEPLINK_COMPONENT_PATTERN = /^[a-z0-9][a-z0-9-]*$/;

export function buildAgentExportDeeplink(options?: { autoExport?: boolean }): string {
  for (const component of [AGENT_EXPORT_EXTENSION_AUTHOR, AGENT_EXPORT_EXTENSION_NAME, AGENT_EXPORT_COMMAND_NAME]) {
    if (!DEEPLINK_COMPONENT_PATTERN.test(component)) {
      throw new Error("Invalid Raycast deeplink component");
    }
  }
  const base = `raycast://extensions/${AGENT_EXPORT_EXTENSION_AUTHOR}/${AGENT_EXPORT_EXTENSION_NAME}/${AGENT_EXPORT_COMMAND_NAME}`;
  if (!options?.autoExport) return base;
  const context = encodeURIComponent(JSON.stringify({ action: REMOTE_VAULT_EXPORT_ACTION }));
  return `${base}?context=${context}`;
}

/** Parse a Raycast launch context; only the exact export action is honored. */
export function remoteVaultExportActionFromLaunchContext(context: unknown): string | undefined {
  if (!context || typeof context !== "object" || Array.isArray(context)) return undefined;
  const action = (context as Record<string, unknown>).action;
  return action === REMOTE_VAULT_EXPORT_ACTION ? REMOTE_VAULT_EXPORT_ACTION : undefined;
}

export type PolicyEntry = {
  item_uuid: string;
  title: string;
  field: string;
  env: string;
  allowed_commands: string[];
  timeout_seconds: number;
};

export type ExportPolicy = {
  version: number;
  items: PolicyEntry[];
};

export type BatchItem = {
  slug: string;
  item_uuid: string;
  title: string;
  field: string;
  env: string;
  allowed_commands: string[];
  timeout_seconds: number;
  /** Unified Remote Vault kind: "api_key" (.cms/.avb) or "website_login" (.avb). */
  kind?: string;
  /** Exact site origin for website_login items. */
  origin?: string;
  /** Bundle produced for this item: legacy OpenSSL CMS ".cms" or sync ".avb". */
  bundle?: "cms" | "avb";
};

export type BatchApprovalPayload = {
  agent: string;
  destination: string;
  reason: string;
  cert_fingerprint: string;
  items: BatchItem[];
};

export type BatchApprovalDecision = {
  approved: boolean;
  reason?: string;
};

export type ExportManifestEntry = {
  slug: string;
  file: string;
  item_uuid: string;
  item: string;
  field: string;
  env: string;
  exported_at: string;
  cert_fingerprint: string;
};

export type LastExport = {
  at: string;
  count: number;
  reason: string;
  cert_fingerprint: string;
  destination: string;
  agent: string;
};

export type ExportManifest = {
  version: number;
  agent: string;
  destination: string;
  exports: ExportManifestEntry[];
  last_export?: LastExport;
};

export type EncryptOptions = {
  plaintext: string;
  certPath: string;
  outPath: string;
  opensslPath?: string;
};

export type ExportBatchOptions = {
  policyPath: string;
  manifestPath: string;
  exportDir: string;
  certPath: string;
  opensslPath?: string;
  agent: string;
  destination: string;
  reason: string;
  approve: (payload: BatchApprovalPayload) => Promise<BatchApprovalDecision>;
  /**
   * Extra unified Remote Vault items (website-login/api_key ".avb" rows from
   * the agent policy) listed in the SAME single Touch ID approval window.
   * They are approval/display-only here: the caller seals each ".avb" bundle
   * with enpass-agent-sync-export only after this approval succeeds.
   */
  additionalApprovalItems?: BatchItem[];
  /**
   * Restrict the ".cms" leg to these item keys ("<uuid>\\u0000<field>").
   * The unified Remote Vault flow uses this so an item that also has an
   * ".avb" row is not exported twice (once per bundle format).
   */
  onlyItemKeys?: string[];
  loadSecrets: (entries: PolicyEntry[]) => Promise<Map<string, string>>;
  encrypt?: (opts: EncryptOptions) => void;
  now?: () => Date;
  certFingerprint?: () => string;
};

export type ExportBatchResult = {
  approved: boolean;
  approval_reason?: string;
  exported: ExportManifestEntry[];
  manifest: ExportManifest;
};

export function expandHome(input: string): string {
  let value = input.trim();
  if (process.platform === "win32") {
    value = value.replace(/%([^%]+)%/g, (match, name: string) => process.env[name] ?? match);
    if (value === "~") return os.homedir();
    if (value.startsWith("~/") || value.startsWith("~\\")) return path.join(os.homedir(), value.slice(2));
    return value;
  }
  const home = os.homedir();
  if (value === "~") return home;
  if (value.startsWith("~/")) return `${home}${value.slice(1)}`;
  return value;
}

export function fieldIdentifier(field: { type: string; label?: string }): string {
  const label = (field.label ?? "").trim();
  return label !== "" ? label : field.type;
}

export function policyPathForPref(agentExportDir?: string): string {
  const exportDir = expandHome(agentExportDir?.trim() || DEFAULT_EXPORT_DIR);
  return path.join(exportDir, "policy.json");
}

export function slugify(input: string): string {
  const value = input
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "");
  return value.slice(0, 48).replace(/-+$/g, "");
}

export function isValidSlug(slug: string): boolean {
  return typeof slug === "string" && SLUG_PATTERN.test(slug) && !slug.includes("..");
}

export function makeSlug(title: string, field: string): string {
  const base = `${slugify(title) || "item"}-${slugify(field) || "field"}`;
  const trimmed = base.slice(0, 64).replace(/-+$/g, "");
  if (!isValidSlug(trimmed)) {
    throw new Error("Could not derive a safe export slug");
  }
  return trimmed;
}

export function envValidationError(env: string): string | null {
  if (typeof env !== "string" || !ENV_PATTERN.test(env)) {
    return "Env var name must match ^[A-Z][A-Z0-9_]*$";
  }
  if (env === "MASTERPW" || env.startsWith("ENP_PIN")) {
    return `${env} is forbidden in agent mode`;
  }
  return null;
}

export function isValidEnvName(env: string): boolean {
  return envValidationError(env) === null;
}

export function defaultEnvName(title: string, field: string): string {
  const titlePart = (
    title
      .toUpperCase()
      .replace(/[^A-Z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "") || "AGENT_SECRET"
  ).slice(0, 48);
  const fieldPart = (
    field
      .toUpperCase()
      .replace(/[^A-Z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "") || "SECRET"
  ).slice(0, 16);
  let candidate =
    fieldPart === "PASSWORD" && /_(KEY|TOKEN|SECRET|PASSWORD|PASS|PIN)$/.test(titlePart)
      ? titlePart
      : `${titlePart}_${fieldPart}`;
  candidate = candidate
    .replace(/_+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 64);
  if (/^[0-9]/.test(candidate)) candidate = `SECRET_${candidate}`.slice(0, 64);
  return candidate || "AGENT_SECRET";
}

export function timeoutValidationError(timeout: unknown): string | null {
  if (typeof timeout !== "number" || !Number.isInteger(timeout) || timeout < 1 || timeout > 3600) {
    return "Timeout must be an integer from 1 to 3600 seconds";
  }
  return null;
}

export function normalizeAllowedCommands(input: string | string[]): string[] {
  const items = Array.isArray(input) ? input : input.split(/[\n,]+/);
  return items.map((item) => item.trim()).filter(Boolean);
}

export function allowedCommandsValidationError(commands: unknown): string | null {
  if (!Array.isArray(commands) || commands.length === 0) {
    return "At least one allowed command is required";
  }
  for (const command of commands) {
    if (typeof command !== "string" || command.trim() === "" || /[\0\r\n]/.test(command) || command.length > 256) {
      return "Allowed commands must be short non-empty strings without control characters";
    }
  }
  return null;
}

export function validatePolicyEntry(entry: PolicyEntry): string[] {
  const errors: string[] = [];
  if (typeof entry.item_uuid !== "string" || entry.item_uuid.trim() === "") errors.push("item UUID is required");
  if (typeof entry.title !== "string" || entry.title.trim() === "") errors.push("title is required");
  if (typeof entry.field !== "string" || entry.field.trim() === "") errors.push("field is required");
  const envError = envValidationError(entry.env);
  if (envError) errors.push(envError);
  const commandError = allowedCommandsValidationError(entry.allowed_commands);
  if (commandError) errors.push(commandError);
  const timeoutError = timeoutValidationError(entry.timeout_seconds);
  if (timeoutError) errors.push(timeoutError);
  return errors;
}

function ensurePrivateDir(dir: string): void {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    /* best effort; parent may be a mount */
  }
}

export function writePrivateFileAtomic(filePath: string, data: string | Buffer): void {
  const dir = path.dirname(filePath);
  ensurePrivateDir(dir);
  const tmp = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`);
  try {
    fs.writeFileSync(tmp, data, { mode: 0o600 });
    try {
      fs.chmodSync(tmp, 0o600);
    } catch {
      /* best effort */
    }
    fs.renameSync(tmp, filePath);
  } catch (e) {
    try {
      fs.unlinkSync(tmp);
    } catch {
      /* ignore cleanup */
    }
    throw e;
  }
}

export function loadPolicy(policyPath: string): ExportPolicy {
  const resolved = expandHome(policyPath);
  let text: string;
  try {
    text = fs.readFileSync(resolved, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") {
      return { version: AGENT_EXPORT_VERSION, items: [] };
    }
    throw new Error("Could not read opt-in policy file");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("Opt-in policy file is not valid JSON");
  }
  const record = parsed as Partial<ExportPolicy>;
  if (!record || !Array.isArray(record.items)) {
    throw new Error("Opt-in policy file has invalid shape");
  }
  const items: PolicyEntry[] = [];
  const seen = new Set<string>();
  for (const raw of record.items) {
    const entry = raw as PolicyEntry;
    const errors = validatePolicyEntry(entry);
    if (errors.length > 0) throw new Error(`Invalid opt-in policy entry: ${errors.join("; ")}`);
    const key = `${entry.item_uuid}\u0000${entry.field}`;
    if (seen.has(key)) throw new Error("Duplicate opt-in policy entry for item/field");
    seen.add(key);
    items.push({
      item_uuid: entry.item_uuid,
      title: entry.title,
      field: entry.field,
      env: entry.env,
      allowed_commands: entry.allowed_commands.map((c) => c.trim()),
      timeout_seconds: entry.timeout_seconds,
    });
  }
  return { version: AGENT_EXPORT_VERSION, items };
}

export function savePolicy(policyPath: string, policy: ExportPolicy): ExportPolicy {
  const seen = new Set<string>();
  const items: PolicyEntry[] = [];
  for (const entry of policy.items) {
    const errors = validatePolicyEntry(entry);
    if (errors.length > 0) throw new Error(`Invalid opt-in policy entry: ${errors.join("; ")}`);
    const key = `${entry.item_uuid}\u0000${entry.field}`;
    if (seen.has(key)) throw new Error("Duplicate opt-in policy entry for item/field");
    seen.add(key);
    items.push({
      item_uuid: entry.item_uuid,
      title: entry.title,
      field: entry.field,
      env: entry.env,
      allowed_commands: entry.allowed_commands.map((c) => c.trim()),
      timeout_seconds: entry.timeout_seconds,
    });
  }
  const clean: ExportPolicy = { version: AGENT_EXPORT_VERSION, items };
  writePrivateFileAtomic(expandHome(policyPath), JSON.stringify(clean, null, 2) + "\n");
  return clean;
}

export function loadManifest(manifestPath: string): ExportManifest {
  const resolved = expandHome(manifestPath);
  let text: string;
  try {
    text = fs.readFileSync(resolved, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") {
      return {
        version: AGENT_EXPORT_VERSION,
        agent: DEFAULT_AGENT_LABEL,
        destination: DEFAULT_LIGHTSAIL_DESTINATION,
        exports: [],
      };
    }
    throw new Error("Could not read exported manifest");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("Exported manifest is not valid JSON");
  }
  const record = parsed as Partial<ExportManifest>;
  if (!record || !Array.isArray(record.exports)) {
    throw new Error("Exported manifest has invalid shape");
  }
  return {
    version: AGENT_EXPORT_VERSION,
    agent: typeof record.agent === "string" ? record.agent : DEFAULT_AGENT_LABEL,
    destination: typeof record.destination === "string" ? record.destination : DEFAULT_LIGHTSAIL_DESTINATION,
    exports: record.exports as ExportManifestEntry[],
    last_export: record.last_export as LastExport | undefined,
  };
}

export function saveManifest(manifestPath: string, manifest: ExportManifest): ExportManifest {
  const clean: ExportManifest = {
    version: AGENT_EXPORT_VERSION,
    agent: manifest.agent,
    destination: manifest.destination,
    exports: manifest.exports,
  };
  if (manifest.last_export) clean.last_export = manifest.last_export;
  writePrivateFileAtomic(expandHome(manifestPath), JSON.stringify(clean, null, 2) + "\n");
  return clean;
}

export function certFingerprint(certPath: string): string {
  const resolved = expandHome(certPath);
  try {
    const cert = fs.readFileSync(resolved);
    const x509 = new crypto.X509Certificate(cert);
    const fp = x509.fingerprint256;
    return fp.startsWith("SHA256:") ? fp : `SHA256:${fp}`;
  } catch {
    throw new Error("Could not read Lightsail vault public certificate");
  }
}

export function encryptWithCert(options: EncryptOptions): void {
  if (!options.plaintext) throw new Error("Missing plaintext to encrypt");
  const certPath = expandHome(options.certPath);
  if (!fs.existsSync(certPath)) throw new Error("Lightsail vault certificate not found");
  const outPath = options.outPath;
  const dir = path.dirname(outPath);
  ensurePrivateDir(dir);
  const openssl = options.opensslPath || DEFAULT_OPENSSL_PATH;
  const tmp = path.join(dir, `.${path.basename(outPath)}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`);
  try {
    const result = spawnSync(openssl, ["cms", "-encrypt", "-binary", "-outform", "DER", "-out", tmp, certPath], {
      input: Buffer.from(options.plaintext, "utf8"),
      encoding: "utf8",
      timeout: 30_000,
      maxBuffer: 4 * 1024 * 1024,
      stdio: ["pipe", "pipe", "pipe"],
    });
    if (result.error || result.status !== 0) {
      throw new Error(`OpenSSL CMS encryption failed${result.status === null ? "" : ` (exit ${result.status})`}`);
    }
    try {
      fs.chmodSync(tmp, 0o600);
    } catch {
      /* best effort */
    }
    fs.renameSync(tmp, outPath);
  } catch (e) {
    try {
      fs.unlinkSync(tmp);
    } catch {
      /* ignore cleanup */
    }
    throw e instanceof Error ? e : new Error("OpenSSL CMS encryption failed");
  }
}

export function runBatchApprovalHelper(
  helperPath: string,
  payload: BatchApprovalPayload,
  timeoutMs = 180_000,
): Promise<BatchApprovalDecision> {
  const resolved = expandHome(helperPath);
  const serialized = JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    const child = execFile(
      resolved,
      ["--batch-export"],
      { timeout: timeoutMs, maxBuffer: 1024 * 1024, encoding: "utf8" },
      (err, stdout) => {
        if (err) {
          reject(new Error("Approval helper failed or was cancelled"));
          return;
        }
        try {
          const parsed = JSON.parse(String(stdout).trim()) as BatchApprovalDecision;
          if (typeof parsed.approved !== "boolean") throw new Error("bad decision");
          resolve({ approved: parsed.approved, reason: typeof parsed.reason === "string" ? parsed.reason : undefined });
        } catch {
          reject(new Error("Approval helper returned an invalid response"));
        }
      },
    );
    if (!child.stdin) {
      reject(new Error("Approval helper did not accept input"));
      return;
    }
    child.stdin.end(serialized);
  });
}

export type ToggleOptInResult = {
  policy: ExportPolicy;
  action: "added" | "removed";
  entry?: PolicyEntry;
  removedCount?: number;
};

export function policyEntryKey(item_uuid: string, field: string): string {
  return `${item_uuid}\u0000${field}`;
}

export function findOptIn(policy: ExportPolicy, item_uuid: string, field: string): PolicyEntry | undefined {
  const key = policyEntryKey(item_uuid, field);
  return policy.items.find((item) => policyEntryKey(item.item_uuid, item.field) === key);
}

export function isOptedIn(policy: ExportPolicy, item_uuid: string, field: string): boolean {
  return findOptIn(policy, item_uuid, field) !== undefined;
}

export function uniqueEnvName(policy: ExportPolicy, baseEnv: string, item_uuid: string, field: string): string {
  const envError = envValidationError(baseEnv);
  if (envError) throw new Error(envError);
  const key = policyEntryKey(item_uuid, field);
  const used = new Set(
    policy.items.filter((item) => policyEntryKey(item.item_uuid, item.field) !== key).map((item) => item.env),
  );
  if (!used.has(baseEnv)) return baseEnv;
  for (let suffix = 2; suffix < 10_000; suffix++) {
    const tail = `_${suffix}`;
    const candidate = `${baseEnv.slice(0, 64 - tail.length).replace(/_+$/g, "")}${tail}`;
    if (envValidationError(candidate) === null && !used.has(candidate)) return candidate;
  }
  throw new Error("No unique env var name is available for this policy entry");
}

export function removeOptIn(policy: ExportPolicy, item_uuid: string, field: string): ExportPolicy {
  const key = policyEntryKey(item_uuid, field);
  return {
    version: AGENT_EXPORT_VERSION,
    items: policy.items
      .filter((item) => policyEntryKey(item.item_uuid, item.field) !== key)
      .map((item) => ({ ...item, allowed_commands: [...item.allowed_commands] })),
  };
}

export type OptInInput = {
  item_uuid: string;
  title: string;
  field: string;
  env?: string;
  allowed_commands?: string[];
  timeout_seconds?: number;
};

export function buildOptInEntry(policy: ExportPolicy, input: OptInInput): PolicyEntry {
  const itemUuid = input.item_uuid.trim();
  const title = input.title.trim();
  const field = input.field.trim();
  const baseEnv = (input.env ?? defaultEnvName(title, field)).trim();
  if (itemUuid === "" || title === "" || field === "") {
    throw new Error("item UUID, title and field are required for Remote Vault opt-in");
  }
  const env = uniqueEnvName(policy, baseEnv, itemUuid, field);
  const entry: PolicyEntry = {
    item_uuid: itemUuid,
    title,
    field,
    env,
    allowed_commands: [...(input.allowed_commands ?? DEFAULT_OPT_IN_ALLOWED_COMMANDS)],
    timeout_seconds: input.timeout_seconds ?? DEFAULT_OPT_IN_TIMEOUT_SECONDS,
  };
  const errors = validatePolicyEntry(entry);
  if (errors.length > 0) throw new Error(`Invalid Remote Vault opt-in: ${errors.join("; ")}`);
  // Ensure the title/field pair can derive a safe export slug as well.
  makeSlug(title, field);
  return entry;
}

export function addOptIn(policy: ExportPolicy, input: OptInInput): { policy: ExportPolicy; entry: PolicyEntry } {
  const cleaned = removeOptIn(policy, input.item_uuid, input.field);
  const entry = buildOptInEntry(cleaned, input);
  return {
    policy: { version: AGENT_EXPORT_VERSION, items: [...cleaned.items, entry] },
    entry,
  };
}

export function toggleOptIn(policy: ExportPolicy, input: OptInInput): ToggleOptInResult {
  const key = policyEntryKey(input.item_uuid, input.field);
  const existing = policy.items.filter((item) => policyEntryKey(item.item_uuid, item.field) === key);
  if (existing.length > 0) {
    return {
      policy: removeOptIn(policy, input.item_uuid, input.field),
      action: "removed",
      entry: existing[0],
      removedCount: existing.length,
    };
  }
  const added = addOptIn(policy, input);
  return { policy: added.policy, action: "added", entry: added.entry };
}

const CREATED_UUID_PATTERN = /UUID:\s*([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/;

/** Extract the new entry UUID from enpasscli's create output/log line. */
export function parseCreatedEntryUuid(output: string): string | undefined {
  const match = CREATED_UUID_PATTERN.exec(output ?? "");
  return match ? match[1] : undefined;
}

export function secretKey(item_uuid: string, field: string): string {
  return `${item_uuid}\u0000${field}`;
}

export function buildBatchApprovalPayload(options: {
  agent: string;
  destination: string;
  reason: string;
  certFingerprint: string;
  items: BatchItem[];
}): BatchApprovalPayload {
  validateBatchContext(options.agent, options.destination, options.reason);
  if (!Array.isArray(options.items) || options.items.length === 0) {
    throw new Error("At least one opted-in item is required for batch export approval");
  }
  return {
    agent: options.agent,
    destination: options.destination,
    reason: options.reason,
    cert_fingerprint: options.certFingerprint,
    items: options.items,
  };
}

function validateBatchContext(agent: string, destination: string, reason: string): void {
  if (
    typeof agent !== "string" ||
    agent.trim() === "" ||
    /^(unknown|\(unknown agent\)|\(unknown\))$/i.test(agent.trim())
  ) {
    throw new Error("Agent is required for batch export approval");
  }
  if (typeof destination !== "string" || destination.trim() === "") {
    throw new Error("Destination is required for batch export approval");
  }
  if (typeof reason !== "string" || reason.trim() === "") {
    throw new Error("Reason is required for batch export approval");
  }
}

export async function exportOptedInItems(options: ExportBatchOptions): Promise<ExportBatchResult> {
  validateBatchContext(options.agent, options.destination, options.reason);
  const policy = loadPolicy(options.policyPath);
  const manifest = loadManifest(options.manifestPath);
  const policyItems =
    options.onlyItemKeys !== undefined
      ? policy.items.filter((item) => options.onlyItemKeys!.includes(secretKey(item.item_uuid, item.field)))
      : policy.items;
  if (policyItems.length === 0) {
    throw new Error("No fields are opted in. Opt in at least one item/field first.");
  }

  const fingerprint = options.certFingerprint ? options.certFingerprint() : certFingerprint(options.certPath);
  const usedSlugs = new Set<string>();
  const batchItems: BatchItem[] = [];
  const entriesWithSlug: Array<PolicyEntry & { slug: string }> = [];
  for (const entry of policyItems) {
    let slug = makeSlug(entry.title, entry.field);
    if (usedSlugs.has(slug)) {
      const suffix = crypto
        .createHash("sha256")
        .update(`${entry.item_uuid}\u0000${entry.field}`)
        .digest("hex")
        .slice(0, 8);
      slug = `${slug.slice(0, 50).replace(/-+$/g, "")}-${suffix}`;
      if (!isValidSlug(slug)) throw new Error("Could not derive a unique safe export slug");
    }
    usedSlugs.add(slug);
    const withSlug = { ...entry, slug };
    entriesWithSlug.push(withSlug);
    batchItems.push({
      slug,
      item_uuid: entry.item_uuid,
      title: entry.title,
      field: entry.field,
      env: entry.env,
      allowed_commands: [...entry.allowed_commands],
      timeout_seconds: entry.timeout_seconds,
      kind: "api_key",
      bundle: "cms",
    });
  }

  // Unified Remote Vault rows (".avb" website-login/api_key) join the same
  // single approval window; they are sealed separately after approval.
  for (const extra of options.additionalApprovalItems ?? []) {
    let slug = extra.slug;
    if (usedSlugs.has(slug)) {
      const suffix = crypto
        .createHash("sha256")
        .update(`${extra.item_uuid}\u0000${extra.field}`)
        .digest("hex")
        .slice(0, 8);
      slug = `${slug.slice(0, 50).replace(/-+$/g, "")}-${suffix}`;
      if (!isValidSlug(slug)) throw new Error("Could not derive a unique safe approval slug");
    }
    usedSlugs.add(slug);
    batchItems.push({ ...extra, slug });
  }

  const payload = buildBatchApprovalPayload({
    agent: options.agent,
    destination: options.destination,
    reason: options.reason,
    certFingerprint: fingerprint,
    items: batchItems,
  });
  const decision = await options.approve(payload);
  if (!decision.approved) {
    return { approved: false, approval_reason: decision.reason, exported: [], manifest };
  }

  // Only after the single batch approval succeeds do we read secrets into memory.
  const secrets = await options.loadSecrets(policyItems);
  const encrypt = options.encrypt ?? encryptWithCert;
  const exportDir = expandHome(options.exportDir);
  ensurePrivateDir(exportDir);
  const now = (options.now ? options.now() : new Date()).toISOString();
  const encryptedPaths: string[] = [];
  const exported: ExportManifestEntry[] = [];
  try {
    for (const entry of entriesWithSlug) {
      const value = secrets.get(secretKey(entry.item_uuid, entry.field));
      if (typeof value !== "string" || value.length === 0) {
        throw new Error(`No value found for opted-in field ${entry.title} / ${entry.field}`);
      }
      const outPath = path.join(exportDir, `${entry.slug}.cms`);
      encrypt({
        plaintext: value,
        certPath: expandHome(options.certPath),
        outPath,
        opensslPath: options.opensslPath,
      });
      encryptedPaths.push(outPath);
      exported.push({
        slug: entry.slug,
        file: `${entry.slug}.cms`,
        item_uuid: entry.item_uuid,
        item: entry.title,
        field: entry.field,
        env: entry.env,
        exported_at: now,
        cert_fingerprint: fingerprint,
      });
    }
  } catch (e) {
    for (const file of encryptedPaths) {
      try {
        fs.unlinkSync(file);
      } catch {
        /* ignore cleanup */
      }
    }
    throw e;
  }

  const retained = manifest.exports.filter(
    (existing) => !exported.some((n) => n.item_uuid === existing.item_uuid && n.field === existing.field),
  );
  const updated: ExportManifest = {
    version: AGENT_EXPORT_VERSION,
    agent: options.agent,
    destination: options.destination,
    exports: [...retained, ...exported],
    last_export: {
      at: now,
      count: exported.length,
      reason: options.reason,
      cert_fingerprint: fingerprint,
      destination: options.destination,
      agent: options.agent,
    },
  };
  saveManifest(options.manifestPath, updated);
  return { approved: true, exported, manifest: updated };
}

export function revokeExport(options: { manifestPath: string; exportDir: string; slug: string }): {
  removed: ExportManifestEntry;
  manifest: ExportManifest;
  remotePath: string;
} {
  if (!isValidSlug(options.slug)) throw new Error("Invalid export slug");
  const manifest = loadManifest(options.manifestPath);
  const index = manifest.exports.findIndex((entry) => entry.slug === options.slug);
  if (index === -1) throw new Error("Export not found in manifest");
  const removed = manifest.exports[index];
  const dir = path.resolve(expandHome(options.exportDir));
  const filePath = path.resolve(dir, `${options.slug}.cms`);
  if (path.dirname(filePath) !== dir) throw new Error("Refusing to delete outside export directory");
  try {
    fs.unlinkSync(filePath);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw new Error("Could not delete encrypted export file");
  }
  manifest.exports.splice(index, 1);
  saveManifest(options.manifestPath, manifest);
  return { removed, manifest, remotePath: `/home/ubuntu/.agent-vault/${options.slug}.cms` };
}
