import { spawn } from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import {
  DEFAULT_CERT_PATH,
  DEFAULT_EXPORT_DIR,
  ExportManifest,
  ExportManifestEntry,
  expandHome,
  isValidSlug,
  loadManifest,
  revokeExport,
  writePrivateFileAtomic,
} from "./agentExportCore";

export const SYNC_STATE_VERSION = 1;
export const DEFAULT_REMOTE_USER = "ubuntu";
export const DEFAULT_REMOTE_PORT = 22;
export const DEFAULT_REMOTE_DIR = "/home/ubuntu/.agent-vault";
export const DEFAULT_SSH_IDENTITY_FILE = "~/.ssh/amazon_lightsail";
export const SSH_BIN = "/usr/bin/ssh";
export const SSH_CONNECT_TIMEOUT_SECONDS = 10;
export const REMOTE_CERT_NAME = "vault.crt";
export const REMOTE_MANIFEST_NAME = "exported.json";
/** Lightsail dir for Go sync bundles (.avb + manifest + revocations). */
export const DEFAULT_SYNC_REMOTE_DIR = "/home/ubuntu/.agent-vault/sync";
export const REMOTE_ISSUER_PUBLIC_KEY_NAME = "issuer-public-key.hex";

export const SYNC_SETUP_GUIDANCE =
  "Set Remote Host to the Lightsail Tailscale MagicDNS name (join Lightsail to your tailnet first) or an SSH host/IP, remote user ubuntu, port 22, remote dir /home/ubuntu/.agent-vault, and an SSH identity file/agent that can authenticate.";

export type SyncPreferences = {
  remoteSyncEnabled?: boolean;
  syncAfterExport?: boolean;
  remoteHost?: string;
  remoteUser?: string;
  remotePort?: string;
  remoteDir?: string;
  sshIdentityFile?: string;
};

export type SyncConfig = {
  enabled: boolean;
  syncAfterExport: boolean;
  host: string;
  user: string;
  port: number;
  remoteDir: string;
  identityFile: string;
};

export type ParsedSyncConfig = {
  config: SyncConfig;
  errors: string[];
  configured: boolean;
};

export type CommandResult = {
  status: number | null;
  stdout: Buffer;
  stderr: string;
  error?: string;
};

export type CommandRunner = (
  argv: string[],
  options?: { input?: Buffer; timeoutMs?: number },
) => Promise<CommandResult>;

export type RemoteTransport = {
  testConnection(): Promise<void>;
  ensureRemoteDir(): Promise<void>;
  uploadFile(localPath: string, remoteFileName: string): Promise<void>;
  deleteFile(remoteFileName: string): Promise<void>;
  fetchFile(remoteFileName: string): Promise<Buffer>;
};

export type PendingRemoteDelete = {
  slug: string;
  file: string;
  requested_at: string;
};

export type SyncLastResult = {
  at: string;
  ok: boolean;
  host: string;
  user: string;
  remote_dir: string;
  uploaded: string[];
  deleted: string[];
  error?: string;
};

export type SyncState = {
  version: number;
  pending_deletes: PendingRemoteDelete[];
  last_sync?: SyncLastResult;
};

export type SyncPlan = {
  uploads: Array<{ name: string; localPath: string }>;
  deletes: PendingRemoteDelete[];
};

export type DryRunResult = {
  host: string;
  user: string;
  port: number;
  remoteDir: string;
  uploads: string[];
  deletes: string[];
};

export type SyncNowOptions = {
  config: SyncConfig;
  transport: RemoteTransport;
  exportDir?: string;
  manifestPath?: string;
  statePath?: string;
  now?: () => Date;
};

export type SyncResult = {
  ok: boolean;
  uploaded: string[];
  deleted: string[];
  pendingDeletes: PendingRemoteDelete[];
  error?: string;
  state: SyncState;
};

export type RevokeWithSyncResult = {
  removed: ExportManifestEntry;
  manifest: ExportManifest;
  remotePath: string;
  remoteDeleted: boolean;
  pendingRemoteDelete: boolean;
  syncError?: string;
  syncResult?: SyncResult;
};

export type FetchCertResult = {
  localPath: string;
  fingerprint: string;
};

export function hostValidationError(host: string): string | null {
  const value = (host ?? "").trim();
  if (value === "") return "Remote host is required (Tailscale MagicDNS name or SSH host/IP)";
  if (value.startsWith("-")) return "Remote host must not start with '-'";
  if (value.length > 253) return "Remote host is too long";
  if (value.includes("..")) return "Remote host contains invalid consecutive dots";
  if (/^[A-Za-z0-9_](?:[A-Za-z0-9._-]*)?$/.test(value)) return null;
  if (/^[0-9A-Fa-f:]+$/.test(value) && value.includes(":")) return null;
  return "Remote host contains forbidden characters";
}

export function remoteUserValidationError(user: string): string | null {
  const value = (user ?? "").trim();
  if (value === "") return "Remote user is required";
  if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(value)) {
    return "Remote user must match a lowercase Unix username (letters, digits, _ or -)";
  }
  return null;
}

export function remotePortValidationError(input: string | number): string | null {
  const raw = String(input ?? "").trim();
  if (!/^[0-9]{1,5}$/.test(raw)) return "Remote port must be an integer from 1 to 65535";
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return "Remote port must be an integer from 1 to 65535";
  return null;
}

export function normalizeRemoteDir(dir: string): string {
  const raw = (dir ?? "").trim();
  if (raw === "") throw new Error("Remote directory is required");
  if (!raw.startsWith("/")) throw new Error("Remote directory must be an absolute path");
  const normalized = raw.length > 1 ? raw.replace(/\/+$/g, "") : raw;
  if (normalized === "/") throw new Error("Remote directory must not be the filesystem root");
  if (normalized.length > 256) throw new Error("Remote directory path is too long");
  if (!/^\/[A-Za-z0-9._/-]+$/.test(normalized)) {
    throw new Error("Remote directory contains forbidden characters");
  }
  const segments = normalized.split("/").slice(1);
  if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) {
    throw new Error("Remote directory contains invalid path segments");
  }
  return normalized;
}

export function remoteDirValidationError(dir: string): string | null {
  try {
    normalizeRemoteDir(dir);
    return null;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

export function identityFileValidationError(input: string): string | null {
  const trimmed = (input ?? "").trim();
  if (trimmed === "") return null;
  if (/[\0\r\n]/.test(trimmed)) return "SSH identity file contains control characters";
  const expanded = expandHome(trimmed);
  if (!expanded.startsWith("/")) return "SSH identity file must resolve to an absolute path";
  if (expanded.length > 512) return "SSH identity file path is too long";
  if (!/^\/[A-Za-z0-9._~/-]+$/.test(expanded)) {
    return "SSH identity file path contains forbidden characters";
  }
  const segments = expanded.split("/").slice(1);
  if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) {
    return "SSH identity file path contains invalid path segments";
  }
  return null;
}

export function validateRemoteAssetName(name: string): void {
  if (typeof name !== "string" || name.length === 0 || name.length > 128) {
    throw new Error("Invalid remote asset name");
  }
  if (name === REMOTE_MANIFEST_NAME || name === REMOTE_CERT_NAME || name === REMOTE_ISSUER_PUBLIC_KEY_NAME) return;
  if (/^[a-z0-9][a-z0-9-]*\.cms$/.test(name) && isValidSlug(name.slice(0, -4))) return;
  // Go sync-bundle artifacts: <bundle-id>.avb / .manifest.json / .revocations.json
  // Default Go bundle IDs are website-login-<hex> / api-key-<hex>; anything
  // else (custom -bundle-id values) is synced manually, not by Raycast.
  for (const suffix of [".avb", ".manifest.json", ".revocations.json"]) {
    if (!name.endsWith(suffix)) continue;
    const base = name.slice(0, -suffix.length);
    if (/^(website-login|api-key)-[a-z0-9-]+$/.test(base) && isValidSlug(base)) return;
  }
  throw new Error("Invalid remote asset name");
}

export type SyncAvbBundleResult = {
  ok: boolean;
  uploaded: string[];
  error?: string;
};

/**
 * Upload one Go sync bundle set (.avb + metadata manifest + signed
 * revocations, plus the public issuer key when present) to the sync dir
 * using the same strict SSH transport as ".cms" sync. Metadata/names only
 * in errors; bundle contents are already encrypted on the Mac.
 */
export async function syncAvbBundle(options: {
  config: SyncConfig;
  transport: RemoteTransport;
  outDir: string;
  bundleID: string;
}): Promise<SyncAvbBundleResult> {
  const uploaded: string[] = [];
  try {
    if (!/^[a-z0-9][a-z0-9-]*$/.test(options.bundleID) || !isValidSlug(options.bundleID)) {
      throw new Error("Invalid sync bundle id");
    }
    const errors = validateSyncConfig(options.config);
    if (errors.length > 0) throw new Error(`Invalid remote sync config: ${errors.join("; ")}`);
    const outDir = expandHome(options.outDir);
    const names = [
      `${options.bundleID}.avb`,
      `${options.bundleID}.manifest.json`,
      `${options.bundleID}.revocations.json`,
    ];
    for (const name of names) {
      if (!fs.existsSync(path.join(outDir, name))) throw new Error(`Missing local sync artifact ${name}`);
    }
    await options.transport.ensureRemoteDir();
    for (const name of names) {
      await options.transport.uploadFile(path.join(outDir, name), name);
      uploaded.push(name);
    }
    const issuerCopy = path.join(outDir, REMOTE_ISSUER_PUBLIC_KEY_NAME);
    if (fs.existsSync(issuerCopy)) {
      await options.transport.uploadFile(issuerCopy, REMOTE_ISSUER_PUBLIC_KEY_NAME);
      uploaded.push(REMOTE_ISSUER_PUBLIC_KEY_NAME);
    }
    return { ok: true, uploaded };
  } catch (e) {
    return { ok: false, uploaded, error: e instanceof Error ? e.message : String(e) };
  }
}

export function parseSyncConfig(prefs: SyncPreferences): ParsedSyncConfig {
  const host = (prefs.remoteHost ?? "").trim();
  const user = (prefs.remoteUser ?? "").trim() || DEFAULT_REMOTE_USER;
  const portRaw = (prefs.remotePort ?? "").trim() || String(DEFAULT_REMOTE_PORT);
  const dirRaw = (prefs.remoteDir ?? "").trim() || DEFAULT_REMOTE_DIR;
  let remoteDir = dirRaw;
  try {
    remoteDir = normalizeRemoteDir(dirRaw);
  } catch {
    /* keep raw for validation error */
  }
  const identityRaw = (prefs.sshIdentityFile ?? "").trim();
  const identityFile = identityRaw ? expandHome(identityRaw) : "";
  const portNumber = /^[0-9]{1,5}$/.test(portRaw) ? Number(portRaw) : 0;

  const config: SyncConfig = {
    enabled: prefs.remoteSyncEnabled === true,
    syncAfterExport: prefs.syncAfterExport !== false,
    host,
    user,
    port: portNumber,
    remoteDir,
    identityFile,
  };
  const errors: string[] = [];
  const hostError = hostValidationError(host);
  if (hostError) errors.push(hostError);
  const userError = remoteUserValidationError(user);
  if (userError) errors.push(userError);
  const portError = remotePortValidationError(portRaw);
  if (portError) errors.push(portError);
  const dirError = remoteDirValidationError(remoteDir);
  if (dirError) errors.push(dirError);
  const identityError = identityFileValidationError(identityFile);
  if (identityError) errors.push(identityError);
  return { config, errors, configured: errors.length === 0 };
}

export function validateSyncConfig(config: SyncConfig): string[] {
  const errors: string[] = [];
  const hostError = hostValidationError(config.host);
  if (hostError) errors.push(hostError);
  const userError = remoteUserValidationError(config.user);
  if (userError) errors.push(userError);
  const portError = remotePortValidationError(config.port);
  if (portError) errors.push(portError);
  const dirError = remoteDirValidationError(config.remoteDir);
  if (dirError) errors.push(dirError);
  const identityError = identityFileValidationError(config.identityFile ?? "");
  if (identityError) errors.push(identityError);
  return errors;
}

export function buildSshArgv(config: SyncConfig, remoteCommand: string, sshPath = SSH_BIN): string[] {
  const errors = validateSyncConfig(config);
  if (errors.length > 0) throw new Error(`Invalid remote sync config: ${errors.join("; ")}`);
  if (typeof remoteCommand !== "string" || remoteCommand === "" || /[\0\r\n]/.test(remoteCommand)) {
    throw new Error("Invalid remote command");
  }
  const remoteDir = normalizeRemoteDir(config.remoteDir);
  if (!remoteDir.startsWith("/")) throw new Error("Invalid remote directory");
  const argv = [
    sshPath,
    "-o",
    "BatchMode=yes",
    "-o",
    `ConnectTimeout=${SSH_CONNECT_TIMEOUT_SECONDS}`,
    "-o",
    "StrictHostKeyChecking=accept-new",
    "-o",
    "NumberOfPasswordPrompts=0",
    "-o",
    "LogLevel=ERROR",
    "-p",
    String(config.port),
    "-l",
    config.user,
  ];
  if (config.identityFile) {
    argv.push("-i", expandHome(config.identityFile), "-o", "IdentitiesOnly=yes");
  }
  argv.push(config.host, remoteCommand);
  return argv;
}

export function defaultCommandRunner(
  argv: string[],
  options: { input?: Buffer; timeoutMs?: number } = {},
): Promise<CommandResult> {
  return new Promise((resolve) => {
    if (!argv || argv.length === 0 || !argv[0]) {
      resolve({ status: null, stdout: Buffer.alloc(0), stderr: "", error: "empty command" });
      return;
    }
    const [program, ...args] = argv;
    let settled = false;
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    const timeoutMs = options.timeoutMs ?? 60_000;
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(program, args, { stdio: ["pipe", "pipe", "pipe"], env: process.env });
    } catch (e) {
      resolve({
        status: null,
        stdout: Buffer.alloc(0),
        stderr: "",
        error: e instanceof Error ? e.message : String(e),
      });
      return;
    }
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill("SIGKILL");
      } catch {
        /* ignore */
      }
      resolve({
        status: null,
        stdout: Buffer.concat(stdoutChunks),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
        error: "remote command timed out",
      });
    }, timeoutMs);
    child.stdout?.on("data", (chunk: Buffer) => {
      if (stdoutBytes >= 2 * 1024 * 1024) return;
      const part =
        chunk.length > 2 * 1024 * 1024 - stdoutBytes ? chunk.subarray(0, 2 * 1024 * 1024 - stdoutBytes) : chunk;
      stdoutChunks.push(part);
      stdoutBytes += part.length;
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderrBytes >= 64 * 1024) return;
      const part = chunk.length > 64 * 1024 - stderrBytes ? chunk.subarray(0, 64 * 1024 - stderrBytes) : chunk;
      stderrChunks.push(part);
      stderrBytes += part.length;
    });
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ status: null, stdout: Buffer.alloc(0), stderr: "", error: err.message });
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        status: code,
        stdout: Buffer.concat(stdoutChunks),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
      });
    });
    if (child.stdin) {
      if (options.input) child.stdin.end(options.input);
      else child.stdin.end();
    }
  });
}

function quoteRemote(value: string): string {
  if (!/^[A-Za-z0-9._/@:-]+$/.test(value)) throw new Error("Unsafe remote value");
  return `'${value}'`;
}

function cleanRemoteError(stderr: string): string {
  const text = (stderr ?? "").trim().replace(/\s+/g, " ");
  return text.length > 300 ? `${text.slice(0, 297)}...` : text;
}

export class SshTransport implements RemoteTransport {
  readonly config: SyncConfig;
  private readonly runner: CommandRunner;
  private readonly sshPath: string;

  constructor(config: SyncConfig, runner: CommandRunner = defaultCommandRunner, sshPath = SSH_BIN) {
    this.config = config;
    this.runner = runner;
    this.sshPath = sshPath;
  }

  private validate(): void {
    const errors = validateSyncConfig(this.config);
    if (errors.length > 0) throw new Error(`Invalid remote sync config: ${errors.join("; ")}`);
  }

  private remotePathFor(remoteFileName: string): string {
    validateRemoteAssetName(remoteFileName);
    return `${normalizeRemoteDir(this.config.remoteDir)}/${remoteFileName}`;
  }

  private async runRemote(command: string, input?: Buffer): Promise<CommandResult> {
    this.validate();
    const argv = buildSshArgv(this.config, command, this.sshPath);
    const result = await this.runner(argv, input ? { input } : undefined);
    if (result.error) throw new Error(`Remote command failed: ${result.error}`);
    if (result.status !== 0) {
      const detail = cleanRemoteError(result.stderr) || `exit ${result.status ?? "unknown"}`;
      throw new Error(`Remote command failed: ${detail}`);
    }
    return result;
  }

  async testConnection(): Promise<void> {
    await this.runRemote("true");
  }

  async ensureRemoteDir(): Promise<void> {
    this.validate();
    const dir = normalizeRemoteDir(this.config.remoteDir);
    await this.runRemote(`mkdir -p ${quoteRemote(dir)} && chmod 700 ${quoteRemote(dir)}`);
  }

  async uploadFile(localPath: string, remoteFileName: string): Promise<void> {
    this.validate();
    const finalPath = this.remotePathFor(remoteFileName);
    const dir = normalizeRemoteDir(this.config.remoteDir);
    const tempName = `.${remoteFileName}.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
    const tempPath = `${dir}/${tempName}`;
    let data: Buffer;
    try {
      data = fs.readFileSync(localPath);
    } catch {
      throw new Error(`Could not read local file for sync: ${path.basename(localPath)}`);
    }
    const command = `cat > ${quoteRemote(tempPath)} && chmod 600 ${quoteRemote(tempPath)} && mv -f ${quoteRemote(tempPath)} ${quoteRemote(finalPath)}`;
    try {
      await this.runRemote(command, data);
    } catch (e) {
      try {
        await this.runRemote(`rm -f ${quoteRemote(tempPath)}`);
      } catch {
        /* best effort cleanup */
      }
      throw e;
    }
  }

  async deleteFile(remoteFileName: string): Promise<void> {
    this.validate();
    const remotePath = this.remotePathFor(remoteFileName);
    await this.runRemote(`rm -f ${quoteRemote(remotePath)}`);
  }

  async fetchFile(remoteFileName: string): Promise<Buffer> {
    if (remoteFileName !== REMOTE_CERT_NAME) {
      throw new Error("Only the public vault.crt certificate may be fetched");
    }
    this.validate();
    const remotePath = this.remotePathFor(remoteFileName);
    const result = await this.runRemote(`cat ${quoteRemote(remotePath)}`);
    return result.stdout;
  }
}

export function syncStatePathForPref(agentExportDir?: string): string {
  return path.join(expandHome(agentExportDir?.trim() || DEFAULT_EXPORT_DIR), "sync-state.json");
}

function validatePendingDelete(value: unknown): PendingRemoteDelete {
  const item = value as Partial<PendingRemoteDelete>;
  if (
    !item ||
    typeof item.slug !== "string" ||
    typeof item.file !== "string" ||
    typeof item.requested_at !== "string"
  ) {
    throw new Error("Invalid pending remote delete entry");
  }
  if (!isValidSlug(item.slug) || item.file !== `${item.slug}.cms`) {
    throw new Error("Invalid pending remote delete slug/file");
  }
  return { slug: item.slug, file: item.file, requested_at: item.requested_at };
}

export function loadSyncState(statePath: string): SyncState {
  const resolved = expandHome(statePath);
  let text: string;
  try {
    text = fs.readFileSync(resolved, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") {
      return { version: SYNC_STATE_VERSION, pending_deletes: [] };
    }
    throw new Error("Could not read remote sync state");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("Remote sync state is not valid JSON");
  }
  const record = parsed as Partial<SyncState>;
  if (!record || !Array.isArray(record.pending_deletes)) {
    throw new Error("Remote sync state has invalid shape");
  }
  return {
    version: SYNC_STATE_VERSION,
    pending_deletes: record.pending_deletes.map(validatePendingDelete),
    last_sync: record.last_sync,
  };
}

export function saveSyncState(statePath: string, state: SyncState): SyncState {
  const clean: SyncState = {
    version: SYNC_STATE_VERSION,
    pending_deletes: state.pending_deletes.map((item) => ({
      slug: item.slug,
      file: item.file,
      requested_at: item.requested_at,
    })),
  };
  if (state.last_sync) clean.last_sync = state.last_sync;
  writePrivateFileAtomic(expandHome(statePath), JSON.stringify(clean, null, 2) + "\n");
  return clean;
}

export function buildSyncPlan(exportDir: string, manifestPath: string, state: SyncState): SyncPlan {
  const resolvedManifest = expandHome(manifestPath);
  if (!fs.existsSync(resolvedManifest)) {
    throw new Error("No local exported.json manifest found; run Agent Export first");
  }
  const manifest = loadManifest(resolvedManifest);
  const resolvedDir = expandHome(exportDir);
  const uploads: SyncPlan["uploads"] = [];
  const seen = new Set<string>();
  for (const entry of manifest.exports) {
    if (!isValidSlug(entry.slug)) throw new Error("Manifest contains an invalid export slug");
    const fileName = `${entry.slug}.cms`;
    if (seen.has(fileName)) continue;
    const localPath = path.join(resolvedDir, fileName);
    if (!fs.existsSync(localPath)) throw new Error(`Missing local encrypted export ${fileName}`);
    uploads.push({ name: fileName, localPath });
    seen.add(fileName);
  }
  uploads.push({ name: REMOTE_MANIFEST_NAME, localPath: resolvedManifest });
  return {
    uploads,
    deletes: state.pending_deletes.map((item) => ({ ...item })),
  };
}

export function dryRunSync(options: {
  config: SyncConfig;
  exportDir?: string;
  manifestPath?: string;
  statePath?: string;
}): DryRunResult {
  const errors = validateSyncConfig(options.config);
  if (errors.length > 0) throw new Error(errors.join("; "));
  const exportDir = expandHome(options.exportDir ?? DEFAULT_EXPORT_DIR);
  const manifestPath = options.manifestPath ?? path.join(exportDir, "exported.json");
  const statePath = options.statePath ?? path.join(exportDir, "sync-state.json");
  const state = loadSyncState(statePath);
  const plan = buildSyncPlan(exportDir, manifestPath, state);
  const remoteDir = normalizeRemoteDir(options.config.remoteDir);
  return {
    host: options.config.host,
    user: options.config.user,
    port: options.config.port,
    remoteDir,
    uploads: plan.uploads.map((item) => `${remoteDir}/${item.name}`),
    deletes: plan.deletes.map((item) => `${remoteDir}/${item.file}`),
  };
}

export async function syncNow(options: SyncNowOptions): Promise<SyncResult> {
  const exportDir = expandHome(options.exportDir ?? DEFAULT_EXPORT_DIR);
  const manifestPath = options.manifestPath ?? path.join(exportDir, "exported.json");
  const statePath = options.statePath ?? path.join(exportDir, "sync-state.json");
  const nowIso = (options.now ? options.now() : new Date()).toISOString();
  let state = loadSyncState(statePath);
  const uploaded: string[] = [];
  const deleted: string[] = [];

  try {
    const errors = validateSyncConfig(options.config);
    if (errors.length > 0) throw new Error(`Invalid remote sync config: ${errors.join("; ")}`);
    const plan = buildSyncPlan(exportDir, manifestPath, state);
    await options.transport.ensureRemoteDir();

    for (const pending of plan.deletes) {
      validateRemoteAssetName(pending.file);
      await options.transport.deleteFile(pending.file);
      deleted.push(pending.file);
      state = {
        ...state,
        pending_deletes: state.pending_deletes.filter((item) => item.file !== pending.file),
      };
      saveSyncState(statePath, state);
    }

    for (const upload of plan.uploads) {
      await options.transport.uploadFile(upload.localPath, upload.name);
      uploaded.push(upload.name);
    }

    state = {
      ...state,
      pending_deletes: [],
      last_sync: {
        at: nowIso,
        ok: true,
        host: options.config.host,
        user: options.config.user,
        remote_dir: normalizeRemoteDir(options.config.remoteDir),
        uploaded: [...uploaded],
        deleted: [...deleted],
      },
    };
    saveSyncState(statePath, state);
    return { ok: true, uploaded, deleted, pendingDeletes: [], state };
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    let currentState: SyncState;
    try {
      currentState = loadSyncState(statePath);
    } catch {
      currentState = state;
    }
    let remoteDir = options.config.remoteDir;
    try {
      remoteDir = normalizeRemoteDir(options.config.remoteDir);
    } catch {
      /* keep raw for diagnostics */
    }
    currentState = {
      ...currentState,
      last_sync: {
        at: nowIso,
        ok: false,
        host: options.config.host,
        user: options.config.user,
        remote_dir: remoteDir,
        uploaded: [...uploaded],
        deleted: [...deleted],
        error: message,
      },
    };
    try {
      currentState = saveSyncState(statePath, currentState);
    } catch {
      /* state write failure should not mask sync error */
    }
    return {
      ok: false,
      uploaded,
      deleted,
      pendingDeletes: currentState.pending_deletes,
      error: message,
      state: currentState,
    };
  }
}

export async function testSyncConnection(options: {
  config: SyncConfig;
  transport: RemoteTransport;
}): Promise<{ ok: boolean; message: string }> {
  const errors = validateSyncConfig(options.config);
  if (errors.length > 0) return { ok: false, message: errors.join("; ") };
  try {
    await options.transport.testConnection();
    return {
      ok: true,
      message: `Connected to ${options.config.user}@${options.config.host}:${options.config.port} (${normalizeRemoteDir(options.config.remoteDir)})`,
    };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : String(e) };
  }
}

export async function fetchVaultCertificate(options: {
  config: SyncConfig;
  transport: RemoteTransport;
  localCertPath?: string;
}): Promise<FetchCertResult> {
  const errors = validateSyncConfig(options.config);
  if (errors.length > 0) throw new Error(errors.join("; "));
  const bytes = await options.transport.fetchFile(REMOTE_CERT_NAME);
  if (!bytes || bytes.length === 0 || bytes.length > 2 * 1024 * 1024) {
    throw new Error("Remote vault.crt is empty or too large");
  }
  const text = bytes.toString("utf8");
  if (!text.includes("BEGIN CERTIFICATE") || text.includes("PRIVATE KEY")) {
    throw new Error("Remote vault.crt is not a public certificate; refusing to store it");
  }
  let certificate: crypto.X509Certificate;
  try {
    certificate = new crypto.X509Certificate(bytes);
  } catch {
    throw new Error("Remote vault.crt is not a valid public certificate");
  }
  const rawFingerprint = certificate.fingerprint256;
  const fingerprint = rawFingerprint.startsWith("SHA256:") ? rawFingerprint : `SHA256:${rawFingerprint}`;
  const target = expandHome(options.localCertPath?.trim() || DEFAULT_CERT_PATH);
  writePrivateFileAtomic(target, bytes);
  return { localPath: target, fingerprint };
}

export async function revokeExportWithSync(options: {
  manifestPath: string;
  exportDir: string;
  slug: string;
  statePath?: string;
  sync?: { config: SyncConfig; transport: RemoteTransport };
  now?: () => Date;
}): Promise<RevokeWithSyncResult> {
  const exportDir = expandHome(options.exportDir);
  const statePath = options.statePath ?? path.join(exportDir, "sync-state.json");
  const local = revokeExport({ manifestPath: options.manifestPath, exportDir, slug: options.slug });
  const file = `${local.removed.slug}.cms`;
  let state = loadSyncState(statePath);

  let remotePath = `/home/ubuntu/.agent-vault/${file}`;
  if (options.sync) {
    try {
      remotePath = `${normalizeRemoteDir(options.sync.config.remoteDir)}/${file}`;
    } catch {
      /* keep default display path */
    }
  }

  const shouldHandleRemote =
    options.sync !== undefined && (options.sync.config.enabled || state.last_sync?.ok === true);
  if (!shouldHandleRemote || !options.sync) {
    return {
      removed: local.removed,
      manifest: local.manifest,
      remotePath,
      remoteDeleted: false,
      pendingRemoteDelete: false,
    };
  }

  const nowIso = (options.now ? options.now() : new Date()).toISOString();
  state = {
    ...state,
    pending_deletes: [
      ...state.pending_deletes.filter((item) => item.slug !== local.removed.slug && item.file !== file),
      { slug: local.removed.slug, file, requested_at: nowIso },
    ],
  };
  saveSyncState(statePath, state);

  const configErrors = validateSyncConfig(options.sync.config);
  let syncResult: SyncResult | undefined;
  let syncError: string | undefined;
  if (options.sync.config.enabled && configErrors.length === 0) {
    syncResult = await syncNow({
      config: options.sync.config,
      transport: options.sync.transport,
      exportDir,
      manifestPath: options.manifestPath,
      statePath,
      now: options.now,
    });
    if (!syncResult.ok) syncError = syncResult.error;
  } else if (configErrors.length > 0) {
    syncError = configErrors.join("; ");
  } else {
    syncError = "Remote sync is disabled; pending remote delete will retry on next Sync Now";
  }

  const pendingState = syncResult ? syncResult.state : loadSyncState(statePath);
  const pendingRemoteDelete = pendingState.pending_deletes.some((item) => item.file === file);
  const remoteDeleted = Boolean(syncResult && syncResult.ok && syncResult.deleted.includes(file));
  return {
    removed: local.removed,
    manifest: local.manifest,
    remotePath,
    remoteDeleted,
    pendingRemoteDelete,
    syncError,
    syncResult,
  };
}
