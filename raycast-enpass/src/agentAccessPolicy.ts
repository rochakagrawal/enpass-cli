import { spawn } from "child_process";
import * as fs from "fs";
import {
  ExportPolicy as LegacyRemotePolicy,
  addOptIn,
  expandHome,
  isOptedIn as isLegacyRemoteOptedIn,
  writePrivateFileAtomic,
} from "./agentExportCore";

export const AGENT_ACCESS_POLICY_VERSION = 1;
export const DEFAULT_AGENT_POLICY_PATH = "~/.agent-vault-policy.json";
export const DEFAULT_MAX_LOGIN_REQUESTS_PER_HOUR = 10;
// Remote Vault entries (Rochak 30 Dec 2026) are permanent: 100 years in seconds.
// Revocation, not expiry, is the off-switch; approval is still required per use.
export const DEFAULT_SYNC_MAX_EXPIRY_SECONDS = 100 * 365 * 24 * 60 * 60;

export const REMOTE_VAULT_LABEL = "Add to Remote Vault (Mac-off sync to Lightsail)";
export const REMOTE_VAULT_REMOVE_LABEL = "Remove from Remote Vault (Mac-off sync to Lightsail)";
export const DEFAULT_SYNC_EXPORT_BINARY_PATH = "~/dev/enpass-cli/bin/enpass-agent-sync-export";
export const DEFAULT_SYNC_EXPORT_OUT_DIR = "~/.agent-vault/mac-sync-export";
export const DEFAULT_ISSUER_KEY_PATH = "~/.agent-vault/sync-issuer.ed25519.hex";
export const REMOTE_VAULT_NOT_DELETED_NOTICE =
  "Removed from Remote Vault on this Mac, but the Lightsail copy is NOT deleted yet.";
export const MAC_OFF_SERVER_WARNING =
  "Server compromise warning: if Remote Vault (Mac-off sync to Lightsail) is enabled, this encrypted item is copied to Lightsail. Anyone with root on Lightsail can decrypt synced items without phone approval. Phone approval is policy control, not protection from a compromised server. Leave this off unless you accept that risk for this item.";

export type AgentAccessKind = "website_login";

export type AgentAccessPolicyItem = {
  uuid: string;
  title: string;
  kind: AgentAccessKind;
  origin: string;
  allowed_origins: string[];
  mac_only: true;
  mac_allowed: true;
  command_execution_allowed: false;
  sync_allowed: boolean;
  mac_off_allowed: boolean;
  risk_class: "low_risk";
  field: string;
  username_field: string;
  password_field: string;
  max_requests_per_hour: number;
  max_expiry_seconds: number;
  remote_vault_revoked?: boolean;
  remote_vault_revoked_at?: string;
  revocation_pending?: boolean;
  revocation_exported_at?: string;
};

/**
 * Tombstone for an item unticked from Remote Vault (or deleted) while it was
 * synced. Kept in the policy file after the live item is Mac-only or removed
 * so the pending Lightsail revocation is never lost.
 */
export type RevokedRemoteVaultItem = {
  uuid: string;
  title?: string;
  revoked_at: string;
  revocation_export_pending: boolean;
  revocation_exported_at?: string;
};

/** Preserve any existing command-secret/legacy items untouched. */
export type AgentAccessPolicy = {
  version: number;
  items: Array<Record<string, unknown>>;
  revoked_remote_vault_items?: RevokedRemoteVaultItem[];
};

export type AgentAccessInput = {
  uuid: string;
  title: string;
  url?: string;
  origin?: string;
  allowAgentUseOnMac: boolean;
  allowMacOffSync: boolean;
  usernameField?: string;
  passwordField?: string;
  now?: Date | string;
};

export type AgentAccessView = {
  uuid: string;
  title: string;
  origin: string;
  syncAllowed: boolean;
  remoteVaultRevoked: boolean;
  revocationPending: boolean;
  item: AgentAccessPolicyItem;
};

export type RevocationExportOptions = {
  binaryPath?: string;
  outDir?: string;
  issuerKeyPath?: string;
  bundleId?: string;
};

export type RevocationExportRunner = (
  argv: string[],
) => Promise<{ status: number | null; stderr?: string; error?: string }>;

export type RevocationExportAttempt = {
  attempted: boolean;
  ok: boolean;
  command: string;
  message: string;
  policy: AgentAccessPolicy;
};

export function agentPolicyPathForPref(pref?: string): string {
  return expandHome(pref?.trim() || DEFAULT_AGENT_POLICY_PATH);
}

export function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]";
}

export function normalizeOrigin(rawUrl: string): string {
  const value = (rawUrl ?? "").trim();
  if (!value) throw new Error("An https URL is required before allowing agent use on Mac.");
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Enter a valid https URL (for example https://colemanresearch.com/login) before allowing agent use.");
  }
  if (url.username || url.password) throw new Error("The site URL must not contain a username or password.");
  const protocol = url.protocol.toLowerCase();
  if (protocol !== "https:" && protocol !== "http:") {
    throw new Error("Agent website-login access requires an https URL (http only for localhost/127.0.0.1 dummy pages).");
  }
  if (protocol === "http:" && !isLoopbackHost(url.hostname)) {
    throw new Error("Agent website-login access requires https (http is allowed only for localhost/127.0.0.1 dummy pages).");
  }
  const host = url.hostname.toLowerCase();
  let port = url.port;
  if ((protocol === "https:" && port === "443") || (protocol === "http:" && port === "80")) port = "";
  const hostPort = port
    ? host.includes(":") && !host.startsWith("[")
      ? `[${host}]:${port}`
      : `${host}:${port}`
    : host.includes(":") && !host.startsWith("[")
      ? `[${host}]`
      : host;
  return `${protocol}//${hostPort}`;
}

export function entryOriginFromFields(
  fields: Array<{ type?: string; label?: string; value?: string }> | undefined,
): string {
  const urlField = (fields ?? []).find(
    (field) =>
      (field.type ?? "").toLowerCase() === "url" ||
      /(^|\b)(url|website|site)(\b|$)/i.test((field.label ?? "").trim()),
  );
  if (!urlField || !urlField.value) {
    throw new Error("This item has no URL field. Add the site URL first, then enable agent website-login access.");
  }
  return normalizeOrigin(urlField.value);
}

export function loadAgentAccessPolicy(policyPath: string): AgentAccessPolicy {
  const resolved = expandHome(policyPath);
  let text: string;
  try {
    text = fs.readFileSync(resolved, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") {
      return { version: AGENT_ACCESS_POLICY_VERSION, items: [] };
    }
    throw new Error("Could not read agent access policy file");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("Agent access policy file is not valid JSON");
  }
  const record = parsed as Partial<AgentAccessPolicy>;
  if (!record || !Array.isArray(record.items)) {
    throw new Error("Agent access policy file has invalid shape (expected {items:[...]})");
  }
  return migrateAgentAccessPolicy({
    version: typeof record.version === "number" ? record.version : AGENT_ACCESS_POLICY_VERSION,
    items: record.items.filter((item): item is Record<string, unknown> => !!item && typeof item === "object"),
    revoked_remote_vault_items: normalizeRevokedItems(
      (record as AgentAccessPolicy).revoked_remote_vault_items,
    ),
  });
}

export function saveAgentAccessPolicy(policyPath: string, policy: AgentAccessPolicy): AgentAccessPolicy {
  // Saving always persists migrations (permanent max_expiry for pre-permanent
  // 3600s items, fail-closed Remote Vault flags, revoked tombstones).
  const clean = migrateAgentAccessPolicy({
    version: AGENT_ACCESS_POLICY_VERSION,
    items: policy.items.map((item) => ({ ...item })),
    revoked_remote_vault_items: normalizeRevokedItems(policy.revoked_remote_vault_items),
  });
  writePrivateFileAtomic(expandHome(policyPath), JSON.stringify(clean, null, 2) + "\n");
  return clean;
}

export function isoNow(now?: Date | string): string {
  if (now instanceof Date) return now.toISOString();
  if (typeof now === "string" && now.trim()) return now;
  return new Date().toISOString();
}

export function normalizeRevokedItems(raw: unknown): RevokedRemoteVaultItem[] {
  if (!Array.isArray(raw)) return [];
  const out: RevokedRemoteVaultItem[] = [];
  for (const entry of raw) {
    if (!entry || typeof entry !== "object") continue;
    const record = entry as Record<string, unknown>;
    const uuid = typeof record.uuid === "string" ? record.uuid.trim() : "";
    if (!uuid) continue;
    const item: RevokedRemoteVaultItem = {
      uuid,
      revoked_at:
        typeof record.revoked_at === "string" && record.revoked_at.trim()
          ? record.revoked_at
          : new Date(0).toISOString(),
      revocation_export_pending: record.revocation_export_pending !== false,
    };
    if (typeof record.title === "string" && record.title.trim()) item.title = record.title;
    if (typeof record.revocation_exported_at === "string" && record.revocation_exported_at.trim()) {
      item.revocation_exported_at = record.revocation_exported_at;
    }
    const existing = out.findIndex((entry) => entry.uuid === uuid);
    if (existing >= 0) out[existing] = item;
    else out.push(item);
  }
  return out;
}

function upsertRevokedItem(
  list: RevokedRemoteVaultItem[],
  entry: RevokedRemoteVaultItem,
): RevokedRemoteVaultItem[] {
  const next = list.filter((item) => item.uuid !== entry.uuid);
  next.push(entry);
  return next;
}

function withoutRevokedItem(list: RevokedRemoteVaultItem[], uuid: string): RevokedRemoteVaultItem[] {
  return list.filter((item) => item.uuid !== uuid.trim());
}

function policyWithRevoked(
  base: { version: number; items: Array<Record<string, unknown>> },
  revoked: RevokedRemoteVaultItem[],
): AgentAccessPolicy {
  const clean: AgentAccessPolicy = { version: base.version || AGENT_ACCESS_POLICY_VERSION, items: base.items };
  if (revoked.length > 0) clean.revoked_remote_vault_items = revoked;
  return clean;
}

export function findRevokedRemoteVaultItem(
  policy: AgentAccessPolicy,
  uuid: string,
): RevokedRemoteVaultItem | undefined {
  return normalizeRevokedItems(policy.revoked_remote_vault_items).find((item) => item.uuid === uuid.trim());
}

export function pendingRemoteVaultRevocations(policy: AgentAccessPolicy): RevokedRemoteVaultItem[] {
  return normalizeRevokedItems(policy.revoked_remote_vault_items).filter(
    (item) => item.revocation_export_pending,
  );
}

export function remoteVaultRevocationPending(policy: AgentAccessPolicy, uuid: string): boolean {
  return pendingRemoteVaultRevocations(policy).some((item) => item.uuid === uuid.trim());
}

/** Mark a synced item revoked: tombstone + (when retained) markers on the item. */
export function markRemoteVaultRevoked(
  policy: AgentAccessPolicy,
  uuid: string,
  opts?: { title?: string; now?: Date | string },
): AgentAccessPolicy {
  const cleanUuid = uuid.trim();
  if (!cleanUuid) return policy;
  const nowIso = isoNow(opts?.now);
  const existing = policy.items.find((entry) => entry.uuid === cleanUuid && isWebsiteLoginItem(entry));
  const title =
    opts?.title?.trim() ||
    (typeof existing?.title === "string" ? existing.title : undefined);
  const revoked = upsertRevokedItem(normalizeRevokedItems(policy.revoked_remote_vault_items), {
    uuid: cleanUuid,
    ...(title ? { title } : {}),
    revoked_at: nowIso,
    revocation_export_pending: true,
  });
  const items = policy.items.map((entry) => {
    if (entry.uuid !== cleanUuid || !isWebsiteLoginItem(entry)) return { ...entry };
    return {
      ...entry,
      sync_allowed: false,
      mac_off_allowed: false,
      remote_vault_revoked: true,
      remote_vault_revoked_at: nowIso,
      revocation_pending: true,
    };
  });
  return policyWithRevoked({ version: policy.version, items }, revoked);
}

function shellQuote(value: string): string {
  if (/^[A-Za-z0-9_@%+=:,./~-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function buildRevocationExportArgv(uuid: string, opts?: RevocationExportOptions): string[] {
  const cleanUuid = uuid.trim();
  if (!cleanUuid) throw new Error("UUID is required to build a Remote Vault revocation export command");
  const argv = [
    expandHome(opts?.binaryPath?.trim() || DEFAULT_SYNC_EXPORT_BINARY_PATH),
    "-revoke",
    "-uuid",
    cleanUuid,
  ];
  const bundleId = opts?.bundleId?.trim();
  if (bundleId) argv.push("-bundle-id", bundleId);
  argv.push(
    "-out-dir",
    expandHome(opts?.outDir?.trim() || DEFAULT_SYNC_EXPORT_OUT_DIR),
    "-issuer-key",
    expandHome(opts?.issuerKeyPath?.trim() || DEFAULT_ISSUER_KEY_PATH),
  );
  return argv;
}

export function buildRevocationExportCommand(uuid: string, opts?: RevocationExportOptions): string {
  return buildRevocationExportArgv(uuid, opts).map(shellQuote).join(" ");
}

export function remoteVaultRemovalInstruction(
  uuid: string,
  opts?: RevocationExportOptions & { title?: string },
): string {
  const command = buildRevocationExportCommand(uuid, opts);
  const who = opts?.title?.trim() ? ` for “${opts.title.trim()}”` : "";
  return (
    `${REMOTE_VAULT_NOT_DELETED_NOTICE} Unticking Remote Vault${who} marks it revoked in the Mac policy ` +
    `(revocation pending), but Lightsail root can still decrypt the synced copy until the signed revocation is applied there. ` +
    `Next: 1) Run: ${command} ` +
    `2) Copy the signed .revocations.json it writes to Lightsail ~/.agent-vault/sync/ ` +
    `3) On Lightsail run: scripts/apply-remote-vault-revocation.sh --uuid ${uuid.trim()} --revocations ~/.agent-vault/sync/<file>.revocations.json ` +
    `(applies the revision to revocation-state, deletes bundle+manifest+revocations, verifies list_opted_items no longer shows it).`
  );
}

export function defaultRevocationExportRunner(
  argv: string[],
): Promise<{ status: number | null; stderr?: string; error?: string }> {
  return new Promise((resolve) => {
    if (!argv || argv.length === 0 || !argv[0]) {
      resolve({ status: null, error: "empty revocation export command" });
      return;
    }
    let stderr = "";
    let settled = false;
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(argv[0], argv.slice(1), { stdio: ["ignore", "pipe", "pipe"] });
    } catch (e) {
      resolve({ status: null, error: e instanceof Error ? e.message : String(e) });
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
      resolve({ status: null, error: "revocation export timed out", stderr });
    }, 30_000);
    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderr.length < 512) stderr += chunk.toString("utf8").slice(0, 512 - stderr.length);
    });
    child.stdout?.on("data", () => undefined);
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ status: null, error: err.message, stderr });
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ status: code, stderr });
    });
  });
}

/**
 * Try to run the signed revocation exporter for a pending tombstone. On
 * success the tombstone/item pending flags clear (the Lightsail apply step is
 * still required); on any failure the policy is returned unchanged apart from
 * the pending marker and the exact manual command is surfaced.
 */
export async function attemptRemoteVaultRevocationExport(
  policy: AgentAccessPolicy,
  uuid: string,
  opts?: RevocationExportOptions & { runner?: RevocationExportRunner; now?: Date | string; title?: string },
): Promise<RevocationExportAttempt> {
  const cleanUuid = uuid.trim();
  const command = buildRevocationExportCommand(cleanUuid, opts);
  const tombstone = findRevokedRemoteVaultItem(policy, cleanUuid);
  if (!tombstone?.revocation_export_pending) {
    return {
      attempted: false,
      ok: false,
      command,
      message: `No pending Remote Vault revocation for ${cleanUuid}.`,
      policy,
    };
  }
  const runner = opts?.runner ?? defaultRevocationExportRunner;
  const argv = buildRevocationExportArgv(cleanUuid, opts);
  let outcome: { status: number | null; stderr?: string; error?: string };
  try {
    outcome = await runner(argv);
  } catch (e) {
    outcome = { status: null, error: e instanceof Error ? e.message : String(e) };
  }
  if (outcome.status !== 0) {
    const detail = (outcome.error || outcome.stderr || "").trim();
    return {
      attempted: true,
      ok: false,
      command,
      message: `${remoteVaultRemovalInstruction(cleanUuid, { ...opts, title: opts?.title ?? tombstone.title })}${detail ? ` Exporter did not run (${detail}).` : ""}`,
      policy,
    };
  }
  const exportedAt = isoNow(opts?.now);
  const revoked = normalizeRevokedItems(policy.revoked_remote_vault_items).map((item) =>
    item.uuid === cleanUuid
      ? { ...item, revocation_export_pending: false, revocation_exported_at: exportedAt }
      : item,
  );
  const items = policy.items.map((entry) =>
    entry.uuid === cleanUuid && isWebsiteLoginItem(entry)
      ? { ...entry, revocation_pending: false, revocation_exported_at: exportedAt }
      : { ...entry },
  );
  const outDir = expandHome(opts?.outDir?.trim() || DEFAULT_SYNC_EXPORT_OUT_DIR);
  const fileName = `${opts?.bundleId?.trim() || cleanUuid}.revocations.json`;
  return {
    attempted: true,
    ok: true,
    command,
    message:
      `Signed Remote Vault revocation created: ${outDir}/${fileName}. Lightsail copy is still active until applied: ` +
      `copy that file to Lightsail ~/.agent-vault/sync/ then run scripts/apply-remote-vault-revocation.sh --uuid ${cleanUuid} --revocations ~/.agent-vault/sync/${fileName}`,
    policy: policyWithRevoked({ version: policy.version, items }, revoked),
  };
}

function isWebsiteLoginItem(item: Record<string, unknown>): boolean {
  return item.kind === "website_login";
}

function validateUuidTitle(uuid: string, title: string): { uuid: string; title: string } {
  const cleanUuid = (uuid ?? "").trim();
  const cleanTitle = (title ?? "").trim();
  if (!cleanUuid || !cleanTitle) throw new Error("Item UUID and title are required for agent access policy");
  return { uuid: cleanUuid, title: cleanTitle };
}

export function remoteVaultOn(item: Record<string, unknown> | undefined): boolean {
  return !!item && item.sync_allowed === true && item.mac_off_allowed === true;
}

/**
 * Migration: fail-closed (both flags on stays on; only one on becomes off;
 * revoked items always off) and pre-permanent items (e.g. max_expiry 3600)
 * are upgraded to the permanent default on load, persisted on next save.
 */
export function migrateAgentAccessPolicy(policy: AgentAccessPolicy): AgentAccessPolicy {
  const items = policy.items.map((item) => {
    if (!isWebsiteLoginItem(item)) return { ...item };
    const revoked = item.remote_vault_revoked === true;
    const on = !revoked && remoteVaultOn(item);
    const expiry = item.max_expiry_seconds;
    return {
      ...item,
      sync_allowed: on,
      mac_off_allowed: on,
      max_expiry_seconds:
        typeof expiry === "number" && expiry >= DEFAULT_SYNC_MAX_EXPIRY_SECONDS
          ? expiry
          : DEFAULT_SYNC_MAX_EXPIRY_SECONDS,
    };
  });
  return policyWithRevoked(
    { version: policy.version || AGENT_ACCESS_POLICY_VERSION, items },
    normalizeRevokedItems(policy.revoked_remote_vault_items),
  );
}

export function findAgentAccess(policy: AgentAccessPolicy, uuid: string): AgentAccessView | undefined {
  const item = policy.items.find((entry) => entry.uuid === uuid && isWebsiteLoginItem(entry));
  if (!item) return undefined;
  const origin = typeof item.origin === "string" ? item.origin : "";
  const tombstone = findRevokedRemoteVaultItem(policy, uuid);
  const remoteVaultRevoked = item.remote_vault_revoked === true || tombstone !== undefined;
  const syncAllowed = !remoteVaultRevoked && remoteVaultOn(item);
  const revocationPending =
    tombstone?.revocation_export_pending === true || item.revocation_pending === true;
  const title = typeof item.title === "string" ? item.title : "";
  return {
    uuid,
    title,
    origin,
    syncAllowed,
    remoteVaultRevoked,
    revocationPending,
    item: item as unknown as AgentAccessPolicyItem,
  };
}

export function buildAgentAccessItem(
  input: AgentAccessInput,
  existing?: AgentAccessPolicy,
): AgentAccessPolicyItem {
  if (!input.allowAgentUseOnMac && input.allowMacOffSync) {
    throw new Error("Allow agent use on Mac must be enabled before Mac-off sync to Lightsail.");
  }
  const { uuid, title } = validateUuidTitle(input.uuid, input.title);
  const origin = normalizeOrigin(input.origin ?? input.url ?? "");
  const usernameField = (input.usernameField ?? "username").trim() || "username";
  const passwordField = (input.passwordField ?? "password").trim() || "password";
  if (usernameField === passwordField) throw new Error("Username and password fields must differ");
  const syncAllowed = input.allowAgentUseOnMac && input.allowMacOffSync === true;
  if (existing) {
    const conflict = existing.items.find(
      (entry) => entry.uuid === uuid && !isWebsiteLoginItem(entry) && (entry.env || entry.allowed_commands),
    );
    if (conflict) {
      throw new Error("This item already has a command-secret agent policy; refusing to overwrite it.");
    }
  }
  return {
    uuid,
    title,
    kind: "website_login",
    origin,
    allowed_origins: [origin],
    mac_only: true,
    mac_allowed: true,
    command_execution_allowed: false,
    sync_allowed: syncAllowed,
    mac_off_allowed: syncAllowed,
    risk_class: "low_risk",
    field: passwordField,
    username_field: usernameField,
    password_field: passwordField,
    max_requests_per_hour: DEFAULT_MAX_LOGIN_REQUESTS_PER_HOUR,
    max_expiry_seconds: DEFAULT_SYNC_MAX_EXPIRY_SECONDS,
  };
}

export function removeAgentAccess(
  policy: AgentAccessPolicy,
  uuid: string,
  now?: Date | string,
): AgentAccessPolicy {
  const cleanUuid = uuid.trim();
  const existing = policy.items.find((entry) => entry.uuid === cleanUuid && isWebsiteLoginItem(entry));
  const items = policy.items.filter((item) => !(item.uuid === cleanUuid && isWebsiteLoginItem(item)));
  // Deleting an opt-in that was synced to Remote Vault must leave a revoked
  // tombstone, or the Lightsail copy would silently outlive the Mac opt-in.
  if (existing && remoteVaultOn(existing) && existing.remote_vault_revoked !== true) {
    return markRemoteVaultRevoked(
      { version: policy.version, items, revoked_remote_vault_items: policy.revoked_remote_vault_items },
      cleanUuid,
      { now },
    );
  }
  return policyWithRevoked(
    { version: policy.version, items },
    normalizeRevokedItems(policy.revoked_remote_vault_items),
  );
}

export function setAgentAccess(policy: AgentAccessPolicy, input: AgentAccessInput): AgentAccessPolicy {
  if (!input.allowAgentUseOnMac) {
    if (input.allowMacOffSync) {
      throw new Error("Allow agent use on Mac must be enabled before Mac-off sync to Lightsail.");
    }
    return removeAgentAccess(policy, input.uuid, input.now);
  }
  const cleanUuid = input.uuid.trim();
  const existing = policy.items.find((entry) => entry.uuid === cleanUuid && isWebsiteLoginItem(entry));
  const wasSyncOn = !!existing && existing.remote_vault_revoked !== true && remoteVaultOn(existing);
  const item = buildAgentAccessItem(input, policy);
  const retained = policy.items.filter((entry) => !(entry.uuid === item.uuid && isWebsiteLoginItem(entry)));
  if (item.sync_allowed) {
    // (Re-)enabling Remote Vault clears any earlier revocation tombstone.
    return policyWithRevoked(
      { version: AGENT_ACCESS_POLICY_VERSION, items: [...retained, item as unknown as Record<string, unknown>] },
      withoutRevokedItem(normalizeRevokedItems(policy.revoked_remote_vault_items), item.uuid),
    );
  }
  if (wasSyncOn) {
    // Unticking Remote Vault while keeping Mac use: Mac-only from now on,
    // marked revoked with a pending signed-revocation tombstone.
    const marked = markRemoteVaultRevoked(
      { version: policy.version, items: [...retained, item as unknown as Record<string, unknown>], revoked_remote_vault_items: policy.revoked_remote_vault_items },
      item.uuid,
      { title: item.title, now: input.now },
    );
    return marked;
  }
  return policyWithRevoked(
    { version: AGENT_ACCESS_POLICY_VERSION, items: [...retained, item as unknown as Record<string, unknown>] },
    normalizeRevokedItems(policy.revoked_remote_vault_items),
  );
}

export function accessChanged(
  before: AgentAccessView | undefined,
  allowAgentUseOnMac: boolean,
  allowMacOffSync: boolean,
): boolean {
  if (!allowAgentUseOnMac) return before !== undefined;
  if (!before) return true;
  return before.syncAllowed !== (allowAgentUseOnMac && allowMacOffSync);
}

function copyLegacyPolicy(policy: LegacyRemotePolicy): LegacyRemotePolicy {
  return {
    version: policy.version,
    items: policy.items.map((item) => ({ ...item, allowed_commands: [...item.allowed_commands] })),
  };
}

export function removeLegacyRemoteOptInForUuid(policy: LegacyRemotePolicy, uuid: string): LegacyRemotePolicy {
  const copy = copyLegacyPolicy(policy);
  return {
    version: copy.version,
    items: copy.items.filter((item) => item.item_uuid !== uuid),
  };
}

export function addLegacyRemoteOptIn(
  policy: LegacyRemotePolicy,
  input: { uuid: string; title: string; field?: string },
): LegacyRemotePolicy {
  const field = (input.field ?? "password").trim() || "password";
  if (isLegacyRemoteOptedIn(policy, input.uuid, field) || policy.items.some((item) => item.item_uuid === input.uuid)) {
    return copyLegacyPolicy(policy);
  }
  return copyLegacyPolicy(
    addOptIn(policy, {
      item_uuid: input.uuid,
      title: input.title,
      field,
    }).policy,
  );
}

/**
 * Single Remote Vault toggle mapping: on sets sync_allowed + mac_off_allowed +
 * the legacy policy.json opt-in together; off clears all three.
 */
export function setRemoteVaultAccess(
  agentPolicy: AgentAccessPolicy,
  legacyPolicy: LegacyRemotePolicy,
  input: AgentAccessInput,
): { agentPolicy: AgentAccessPolicy; legacyPolicy: LegacyRemotePolicy } {
  const nextAgent = setAgentAccess(agentPolicy, input);
  const field = (input.passwordField ?? "password").trim() || "password";
  if (!input.allowAgentUseOnMac || !input.allowMacOffSync) {
    return {
      agentPolicy: nextAgent,
      legacyPolicy: removeLegacyRemoteOptInForUuid(legacyPolicy, input.uuid),
    };
  }
  return {
    agentPolicy: nextAgent,
    legacyPolicy: addLegacyRemoteOptIn(legacyPolicy, {
      uuid: input.uuid.trim(),
      title: input.title.trim(),
      field,
    }),
  };
}

/**
 * Combined migration for the merged toggle. Both old states (agent sync flags
 * both on AND legacy remote opt-in present) stay on; anything else is cleared
 * fail-closed so a half-enabled item never silently becomes Remote Vault on.
 */
export function migrateRemoteVaultPolicies(
  agentPolicy: AgentAccessPolicy,
  legacyPolicy: LegacyRemotePolicy,
  now?: Date | string,
): { agentPolicy: AgentAccessPolicy; legacyPolicy: LegacyRemotePolicy } {
  const migrated = migrateAgentAccessPolicy(agentPolicy);
  let nextLegacy = copyLegacyPolicy(legacyPolicy);
  let revoked = normalizeRevokedItems(migrated.revoked_remote_vault_items);
  const items = migrated.items.map((item) => {
    if (!isWebsiteLoginItem(item)) return { ...item };
    const uuid = typeof item.uuid === "string" ? item.uuid : "";
    const title = typeof item.title === "string" ? item.title : "";
    const passwordField = typeof item.password_field === "string" && item.password_field.trim() ? item.password_field : "password";
    const agentOn = remoteVaultOn(item) && item.remote_vault_revoked !== true;
    const legacyOn = isLegacyRemoteOptedIn(nextLegacy, uuid, passwordField) ||
      nextLegacy.items.some((entry) => entry.item_uuid === uuid);
    const on = agentOn && legacyOn;
    if (!on) {
      nextLegacy = removeLegacyRemoteOptInForUuid(nextLegacy, uuid);
      if (agentOn && uuid) {
        // Agent flags said synced but the combined state fails closed to off:
        // leave a revocation tombstone so a possibly synced copy is not orphaned.
        revoked = upsertRevokedItem(revoked, {
          uuid,
          ...(title ? { title } : {}),
          revoked_at: isoNow(now),
          revocation_export_pending: true,
        });
        return {
          ...item,
          sync_allowed: false,
          mac_off_allowed: false,
          remote_vault_revoked: true,
          remote_vault_revoked_at: isoNow(now),
          revocation_pending: true,
        };
      }
      return { ...item, sync_allowed: false, mac_off_allowed: false };
    }
    nextLegacy = addLegacyRemoteOptIn(nextLegacy, { uuid, title, field: passwordField });
    revoked = withoutRevokedItem(revoked, uuid);
    return { ...item, sync_allowed: true, mac_off_allowed: true };
  });
  return {
    agentPolicy: policyWithRevoked({ version: migrated.version, items }, revoked),
    legacyPolicy: nextLegacy,
  };
}
