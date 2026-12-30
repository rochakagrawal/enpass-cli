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
};

/** Preserve any existing command-secret/legacy items untouched. */
export type AgentAccessPolicy = {
  version: number;
  items: Array<Record<string, unknown>>;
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
};

export type AgentAccessView = {
  uuid: string;
  title: string;
  origin: string;
  syncAllowed: boolean;
  item: AgentAccessPolicyItem;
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
  });
}

export function saveAgentAccessPolicy(policyPath: string, policy: AgentAccessPolicy): AgentAccessPolicy {
  const clean: AgentAccessPolicy = {
    version: AGENT_ACCESS_POLICY_VERSION,
    items: policy.items.map((item) => ({ ...item })),
  };
  writePrivateFileAtomic(expandHome(policyPath), JSON.stringify(clean, null, 2) + "\n");
  return clean;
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

/** Migration fail-closed: both flags on stays on; only one on becomes off. */
export function migrateAgentAccessPolicy(policy: AgentAccessPolicy): AgentAccessPolicy {
  return {
    version: policy.version || AGENT_ACCESS_POLICY_VERSION,
    items: policy.items.map((item) => {
      if (!isWebsiteLoginItem(item)) return { ...item };
      const on = remoteVaultOn(item);
      return {
        ...item,
        sync_allowed: on,
        mac_off_allowed: on,
      };
    }),
  };
}

export function findAgentAccess(policy: AgentAccessPolicy, uuid: string): AgentAccessView | undefined {
  const item = policy.items.find((entry) => entry.uuid === uuid && isWebsiteLoginItem(entry));
  if (!item) return undefined;
  const origin = typeof item.origin === "string" ? item.origin : "";
  const syncAllowed = remoteVaultOn(item);
  const title = typeof item.title === "string" ? item.title : "";
  return {
    uuid,
    title,
    origin,
    syncAllowed,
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

export function removeAgentAccess(policy: AgentAccessPolicy, uuid: string): AgentAccessPolicy {
  return {
    version: AGENT_ACCESS_POLICY_VERSION,
    items: policy.items.filter((item) => !(item.uuid === uuid && isWebsiteLoginItem(item))),
  };
}

export function setAgentAccess(policy: AgentAccessPolicy, input: AgentAccessInput): AgentAccessPolicy {
  if (!input.allowAgentUseOnMac) {
    if (input.allowMacOffSync) {
      throw new Error("Allow agent use on Mac must be enabled before Mac-off sync to Lightsail.");
    }
    return removeAgentAccess(policy, input.uuid);
  }
  const item = buildAgentAccessItem(input, policy);
  const retained = policy.items.filter((entry) => !(entry.uuid === item.uuid && isWebsiteLoginItem(entry)));
  return { version: AGENT_ACCESS_POLICY_VERSION, items: [...retained, item as unknown as Record<string, unknown>] };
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
): { agentPolicy: AgentAccessPolicy; legacyPolicy: LegacyRemotePolicy } {
  const migrated = migrateAgentAccessPolicy(agentPolicy);
  let nextLegacy = copyLegacyPolicy(legacyPolicy);
  const items = migrated.items.map((item) => {
    if (!isWebsiteLoginItem(item)) return { ...item };
    const uuid = typeof item.uuid === "string" ? item.uuid : "";
    const title = typeof item.title === "string" ? item.title : "";
    const passwordField = typeof item.password_field === "string" && item.password_field.trim() ? item.password_field : "password";
    const agentOn = remoteVaultOn(item);
    const legacyOn = isLegacyRemoteOptedIn(nextLegacy, uuid, passwordField) ||
      nextLegacy.items.some((entry) => entry.item_uuid === uuid);
    const on = agentOn && legacyOn;
    if (!on) {
      nextLegacy = removeLegacyRemoteOptInForUuid(nextLegacy, uuid);
      return { ...item, sync_allowed: false, mac_off_allowed: false };
    }
    nextLegacy = addLegacyRemoteOptIn(nextLegacy, { uuid, title, field: passwordField });
    return { ...item, sync_allowed: true, mac_off_allowed: true };
  });
  return {
    agentPolicy: { version: migrated.version, items },
    legacyPolicy: nextLegacy,
  };
}
