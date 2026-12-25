import * as fs from "fs";
import { expandHome, writePrivateFileAtomic } from "./agentExportCore";

export const AGENT_ACCESS_POLICY_VERSION = 1;
export const DEFAULT_AGENT_POLICY_PATH = "~/.agent-vault-policy.json";
export const DEFAULT_MAX_LOGIN_REQUESTS_PER_HOUR = 10;
export const DEFAULT_SYNC_MAX_EXPIRY_SECONDS = 3600;

export const MAC_OFF_SERVER_WARNING =
  "Server compromise warning: if Mac-off sync is enabled, this encrypted item is copied to Lightsail. Anyone with root on Lightsail can decrypt synced items without phone approval. Phone approval is policy control, not protection from a compromised server. Leave this off unless you accept that risk for this item.";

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
  return {
    version: typeof record.version === "number" ? record.version : AGENT_ACCESS_POLICY_VERSION,
    items: record.items.filter((item): item is Record<string, unknown> => !!item && typeof item === "object"),
  };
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

export function findAgentAccess(policy: AgentAccessPolicy, uuid: string): AgentAccessView | undefined {
  const item = policy.items.find((entry) => entry.uuid === uuid && isWebsiteLoginItem(entry));
  if (!item) return undefined;
  const origin = typeof item.origin === "string" ? item.origin : "";
  const syncAllowed = item.sync_allowed === true;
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
  const syncAllowed = input.allowAgentUseOnMac && input.allowMacOffSync;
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
