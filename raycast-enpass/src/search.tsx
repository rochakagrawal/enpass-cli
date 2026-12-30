import {
  Action,
  ActionPanel,
  Clipboard,
  Detail,
  Icon,
  LaunchType,
  List,
  launchCommand,
  open,
  showHUD,
  showToast,
  Toast,
  getPreferenceValues,
  useNavigation,
} from "@raycast/api";
import { createHmac } from "crypto";
import { useCallback, useEffect, useMemo, useState } from "react";
import { EntryView, FieldView, openEnpass, runEnpassOnce } from "./enpass";
import { EditLogin } from "./EditLogin";
import {
  ExportPolicy,
  fieldIdentifier,
  findOptIn,
  isOptedIn,
  loadPolicy,
  policyPathForPref,
  savePolicy,
  toggleOptIn,
} from "./agentExportCore";
import {
  AgentAccessPolicy,
  AgentAccessView,
  MAC_OFF_SERVER_WARNING,
  REMOTE_VAULT_LABEL,
  REMOTE_VAULT_REMOVE_LABEL,
  agentPolicyPathForPref,
  attemptRemoteVaultRevocationExport,
  buildRevocationExportCommand,
  entryOriginFromFields,
  findAgentAccess,
  loadAgentAccessPolicy,
  removeLegacyRemoteOptInForUuid,
  saveAgentAccessPolicy,
  setAgentAccess,
  setRemoteVaultAccess,
} from "./agentAccessPolicy";
import { collectSnippetExportItems, writeSnippetExport } from "./snippetExportCore";
import { buildFloatingReferencePayload, floatingReferenceURL } from "./floatingReferenceCore";
import { WindowsUnlockForm } from "./WindowsUnlockForm";
import { cmdShortcut } from "./shortcuts";

type Row = {
  key: string;
  entry: EntryView;
  field: FieldView;
  label: string;
  section?: string;
  order: number;
};

/**
 * Key scan order inside an entry: username/email, URL, password, notes, then
 * everything else in its original vault order. This keeps matches ranked by
 * relevance while stopping custom fields from pushing the useful rows down.
 */
function fieldPriority(row: Row): number {
  if (row.field.type === "note") return 3;
  switch (row.field.type) {
    case "username":
    case "email":
      return 0;
    case "url":
      return 1;
    case "password":
      return 2;
    default:
      return 10;
  }
}

const TYPE_LABELS: Record<string, string> = {
  username: "Username",
  password: "Password",
  email: "Email",
  url: "URL",
  totp: "TOTP",
  note: "Notes",
  phone: "Phone",
  text: "Field",
};

function fieldLabel(field: FieldView): string {
  if (field.label && field.label.trim() !== "") return field.label.trim();
  return TYPE_LABELS[field.type] ?? field.type;
}

/** Decode a base32 TOTP secret (RFC 4648, padding and spaces tolerated). */
function base32Decode(secret: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = secret
    .replace(/[\s-]+/g, "")
    .replace(/=+$/, "")
    .toUpperCase();
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/** Compute the current RFC 6238 code, accepting a raw secret or an otpauth:// URL. */
function totpCode(secret: string, now = Date.now()): string | null {
  let raw = secret.trim();
  let period = 30;
  let digits = 6;
  let algorithm = "sha1";

  if (raw.toLowerCase().startsWith("otpauth://")) {
    const params = new URLSearchParams(raw.split("?")[1] ?? "");
    raw = params.get("secret") ?? "";
    period = Number(params.get("period") ?? 30) || 30;
    digits = Number(params.get("digits") ?? 6) || 6;
    algorithm = (params.get("algorithm") ?? "sha1").toLowerCase();
  }
  if (!raw) return null;

  const counter = Math.floor(now / 1000 / period);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac(algorithm, base32Decode(raw)).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3]) %
    10 ** digits;
  return code.toString().padStart(digits, "0");
}

function previewValue(value: string, hidden: boolean): string | undefined {
  if (value === undefined || value === "") return undefined;
  if (hidden) return "••••••••";
  const single = value.replace(/\s+/g, " ").trim();
  return single.length > 80 ? `${single.slice(0, 77)}…` : single;
}

export default function Command() {
  const [entries, setEntries] = useState<EntryView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>();
  const [needsUnlock, setNeedsUnlock] = useState(false);
  const [unlockError, setUnlockError] = useState<string>();
  const [unlocking, setUnlocking] = useState(false);
  const [query, setQuery] = useState("");
  const [, setTick] = useState(0);
  const policyPath = useMemo(
    () => policyPathForPref(getPreferenceValues<{ agentExportDir?: string }>().agentExportDir),
    [],
  );
  const [policy, setPolicy] = useState<ExportPolicy>({ version: 1, items: [] });
  const agentPolicyPath = useMemo(
    () => agentPolicyPathForPref(getPreferenceValues<{ agentPolicyPath?: string }>().agentPolicyPath),
    [],
  );
  const [agentPolicy, setAgentPolicy] = useState<AgentAccessPolicy>({ version: 1, items: [] });

  const loadAgentPolicy = useCallback(async () => {
    try {
      setAgentPolicy(loadAgentAccessPolicy(agentPolicyPath));
    } catch (e) {
      setAgentPolicy({ version: 1, items: [] });
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not read agent access policy",
        message: e instanceof Error ? e.message : String(e),
      });
    }
  }, [agentPolicyPath]);

  const loadRemotePolicy = useCallback(async () => {
    try {
      setPolicy(loadPolicy(policyPath));
    } catch (e) {
      setPolicy({ version: 1, items: [] });
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not read Remote Vault policy",
        message: e instanceof Error ? e.message : String(e),
      });
    }
  }, [policyPath]);

  useEffect(() => {
    void loadRemotePolicy();
  }, [loadRemotePolicy]);

  useEffect(() => {
    void loadAgentPolicy();
  }, [loadAgentPolicy]);

  const syncExportBinaryPath = useMemo(
    () => getPreferenceValues<{ syncExportBinaryPath?: string }>().syncExportBinaryPath,
    [],
  );

  /**
   * After an untick/delete of a synced item is saved (policy already marked
   * revoked+pending), try to sign the revocation locally and surface the
   * exact remaining Lightsail apply step. Returns the user-facing message.
   */
  const finishRemoteVaultRemoval = useCallback(
    async (policyAfterSave: AgentAccessPolicy, entry: EntryView): Promise<string> => {
      const attempt = await attemptRemoteVaultRevocationExport(policyAfterSave, entry.uuid, {
        binaryPath: syncExportBinaryPath || undefined,
        title: entry.title,
      });
      if (attempt.policy !== policyAfterSave) {
        setAgentPolicy(saveAgentAccessPolicy(agentPolicyPath, attempt.policy));
      }
      await Clipboard.copy(
        attempt.ok
          ? `scripts/apply-remote-vault-revocation.sh --uuid ${entry.uuid} --revocations ~/.agent-vault/sync/${entry.uuid}.revocations.json`
          : attempt.command,
      );
      return attempt.message;
    },
    [agentPolicyPath, syncExportBinaryPath],
  );

  const copyRevocationCommand = useCallback(
    async (entry: EntryView) => {
      const command = buildRevocationExportCommand(entry.uuid, {
        binaryPath: syncExportBinaryPath || undefined,
      });
      await Clipboard.copy(command);
      await showToast({
        style: Toast.Style.Success,
        title: "Revocation command copied",
        message: command,
      });
    },
    [syncExportBinaryPath],
  );

  const toggleAgentUseOnMac = useCallback(
    async (entry: EntryView) => {
      try {
        const current = loadAgentAccessPolicy(agentPolicyPath);
        const existing = findAgentAccess(current, entry.uuid);
        if (existing) {
          const wasSyncOn = existing.syncAllowed;
          const next = setAgentAccess(current, {
            uuid: entry.uuid,
            title: entry.title,
            origin: existing.origin,
            allowAgentUseOnMac: false,
            allowMacOffSync: false,
          });
          const legacy = removeLegacyRemoteOptInForUuid(loadPolicy(policyPath), entry.uuid);
          savePolicy(policyPath, legacy);
          setPolicy(legacy);
          setAgentPolicy(saveAgentAccessPolicy(agentPolicyPath, next));
          if (wasSyncOn) {
            const message = await finishRemoteVaultRemoval(next, entry);
            await showToast({
              style: Toast.Style.Failure,
              title: "Remote Vault removal pending on Lightsail",
              message,
            });
          } else {
            await showToast({
              style: Toast.Style.Success,
              title: "Agent use on Mac disabled",
              message: `${entry.title} · also cleared Remote Vault`,
            });
          }
          return;
        }
        const origin = entryOriginFromFields(entry.fields);
        const legacy = removeLegacyRemoteOptInForUuid(loadPolicy(policyPath), entry.uuid);
        const { agentPolicy: next, legacyPolicy: nextLegacy } = setRemoteVaultAccess(current, legacy, {
          uuid: entry.uuid,
          title: entry.title,
          origin,
          allowAgentUseOnMac: true,
          allowMacOffSync: false,
        });
        setPolicy(savePolicy(policyPath, nextLegacy));
        setAgentPolicy(saveAgentAccessPolicy(agentPolicyPath, next));
        await showToast({
          style: Toast.Style.Success,
          title: "Agent use on Mac enabled",
          message: `${entry.title} · website login for ${origin}`,
        });
      } catch (e) {
        await showToast({
          style: Toast.Style.Failure,
          title: "Could not update agent use on Mac",
          message: e instanceof Error ? e.message : String(e),
        });
      }
    },
    [agentPolicyPath, policyPath, finishRemoteVaultRemoval],
  );

  const toggleRemoteVault = useCallback(
    async (entry: EntryView, field: FieldView, label: string) => {
      try {
        const currentLegacy = loadPolicy(policyPath);
        const currentAgent = loadAgentAccessPolicy(agentPolicyPath);
        const existing = findAgentAccess(currentAgent, entry.uuid);
        if (existing) {
          const nextOn = !existing.syncAllowed;
          const { agentPolicy: nextAgent, legacyPolicy: nextLegacy } = setRemoteVaultAccess(
            currentAgent,
            currentLegacy,
            {
              uuid: entry.uuid,
              title: entry.title,
              origin: existing.origin,
              passwordField:
                typeof (existing.item as unknown as Record<string, unknown>).password_field === "string"
                  ? String((existing.item as unknown as Record<string, unknown>).password_field)
                  : "password",
              allowAgentUseOnMac: true,
              allowMacOffSync: nextOn,
            },
          );
          setPolicy(savePolicy(policyPath, nextLegacy));
          setAgentPolicy(saveAgentAccessPolicy(agentPolicyPath, nextAgent));
          if (!nextOn && existing.syncAllowed) {
            const message = await finishRemoteVaultRemoval(nextAgent, entry);
            await showToast({
              style: Toast.Style.Failure,
              title: "Remote Vault removal pending on Lightsail",
              message,
            });
          } else {
            await showToast({
              style: Toast.Style.Success,
              title: nextOn ? "Added to Remote Vault (Mac-off sync to Lightsail)" : "Removed from Remote Vault",
              message: nextOn ? MAC_OFF_SERVER_WARNING : `${entry.title} stays Mac-only`,
            });
          }
          return;
        }
        const result = toggleOptIn(currentLegacy, {
          item_uuid: entry.uuid,
          title: entry.title,
          field: fieldIdentifier(field),
        });
        const saved = savePolicy(policyPath, result.policy);
        setPolicy(saved);
        if (result.action === "added") {
          await showToast({
            style: Toast.Style.Success,
            title: "Added to Remote Vault",
            message: `${entry.title} / ${label} → ${result.entry?.env ?? ""}`,
          });
        } else {
          await showToast({
            style: Toast.Style.Success,
            title: "Removed from Remote Vault",
            message: `${entry.title} / ${label}`,
          });
        }
      } catch (e) {
        await showToast({
          style: Toast.Style.Failure,
          title: "Could not update Remote Vault",
          message: e instanceof Error ? e.message : String(e),
        });
      }
    },
    [agentPolicyPath, policyPath, finishRemoteVaultRemoval],
  );

  const load = useCallback(async (force = false, masterPassword?: string): Promise<boolean> => {
    setLoading(true);
    setError(undefined);
    try {
      setEntries(await runEnpassOnce(force, masterPassword));
      setNeedsUnlock(false);
      setUnlockError(undefined);
      return true;
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      if (process.platform === "win32") {
        setNeedsUnlock(true);
        setUnlockError(message);
      } else {
        setError(message);
        await showToast({ style: Toast.Style.Failure, title: "Enpass unlock/search failed", message });
      }
      return false;
    } finally {
      setLoading(false);
    }
  }, []);

  const floatReference = useCallback(async (entry: EntryView) => {
    try {
      const payload = buildFloatingReferencePayload(entry);
      await open(floatingReferenceURL(payload));
      await showHUD(`Floating reference → ${payload.title}`);
    } catch (e) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not open floating reference",
        message: e instanceof Error ? e.message : String(e),
      });
    }
  }, []);

  const exportSnippets = useCallback(async () => {
    const items = collectSnippetExportItems(entries);
    if (items.length === 0) {
      await showToast({
        style: Toast.Style.Failure,
        title: "No snippet items to export",
        message: "Expected password-only API/key entries with no URL, username or email.",
      });
      return;
    }
    try {
      const prefs = getPreferenceValues<{ snippetExportDir?: string }>();
      const result = writeSnippetExport(prefs.snippetExportDir, items);
      const home = process.env.HOME ?? "";
      const shown = home && result.path.startsWith(home) ? `~${result.path.slice(home.length)}` : result.path;
      await showHUD(`Exported ${result.count} snippets → ${shown}`);
    } catch (e) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not export snippets",
        message: e instanceof Error ? e.message : String(e),
      });
    }
  }, [entries]);

  useEffect(() => {
    void load();
  }, [load]);

  // Re-render on 30-second TOTP boundaries so codes roll over without
  // re-running the CLI, but don't repaint thousands of rows every second.
  useEffect(() => {
    if (!entries.some((entry) => entry.fields.some((field) => field.type === "totp" && field.value))) return;
    const t = setInterval(() => {
      if (Math.floor(Date.now() / 1000) % 30 === 0) setTick((n) => n + 1);
    }, 1000);
    return () => clearInterval(t);
  }, [entries]);

  const allRows = useMemo<Row[]>(() => {
    const out: Row[] = [];
    for (const entry of entries) {
      let section: string | undefined;
      entry.fields.forEach((field, index) => {
        if (field.type === "section") {
          section = fieldLabel(field);
          return;
        }
        out.push({ key: `${entry.uuid}-${index}`, entry, field, label: fieldLabel(field), section, order: index });
      });
      const note = (entry.note || "").trim();
      if (note) {
        out.push({
          key: `${entry.uuid}-note`,
          entry,
          field: { type: "note", label: "Notes", sensitive: false, value: note },
          label: "Notes",
          order: entry.fields.length,
        });
      }
    }
    return out;
  }, [entries]);

  /**
   * Own ranking instead of the built-in fuzzy filter: an exact/prominent field
   * or entry-title match must come first, and matches buried inside a URL or
   * notes must not flood the list. Every whitespace-separated token must match.
   */
  const sections = useMemo(() => {
    const tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean);

    const scoreOf = (row: Row): number | null => {
      const title = row.entry.title.toLowerCase();
      const label = row.label.toLowerCase();
      const section = (row.section ?? "").toLowerCase();
      const subtitle = (row.entry.subtitle ?? "").toLowerCase();
      const category = (row.entry.category ?? "").toLowerCase();
      const value = row.field.sensitive ? "" : (row.field.value ?? "").toLowerCase();
      const haystack = [title, label, section, subtitle, category, value].join("\n");

      for (const token of tokens) if (!haystack.includes(token)) return null;

      const q = query.trim().toLowerCase();
      if (!q) return 0;
      if (title === q) return 0;
      if (title.startsWith(q)) return 1;
      if (title.includes(q)) return 2;
      if (label.startsWith(q)) return 3;
      if (label.includes(q)) return 4;
      if (section.includes(q) || subtitle.includes(q) || category.includes(q)) return 5;
      return 6;
    };

    const scored = allRows
      .map((row) => ({ row, score: scoreOf(row) }))
      .filter((item): item is { row: Row; score: number } => item.score !== null)
      .sort(
        (a, b) =>
          a.score - b.score ||
          a.row.entry.title.localeCompare(b.row.entry.title) ||
          a.row.entry.uuid.localeCompare(b.row.entry.uuid) ||
          fieldPriority(a.row) - fieldPriority(b.row) ||
          a.row.order - b.row.order ||
          a.row.label.localeCompare(b.row.label),
      );

    const grouped = new Map<string, { entry: EntryView; rows: Row[] }>();
    for (const { row } of scored) {
      if (!grouped.has(row.entry.uuid)) grouped.set(row.entry.uuid, { entry: row.entry, rows: [] });
      grouped.get(row.entry.uuid)!.rows.push(row);
    }
    return Array.from(grouped.values());
  }, [allRows, query]);

  if (needsUnlock) {
    return (
      <WindowsUnlockForm
        error={unlockError}
        busy={unlocking}
        onSubmit={(masterPassword) => {
          if (!masterPassword) {
            void showToast({ style: Toast.Style.Failure, title: "Master password is required" });
            return;
          }
          setUnlocking(true);
          void (async () => {
            const ok = await load(true, masterPassword);
            setUnlocking(false);
            if (ok) await showHUD("Vault unlocked · Windows key saved");
          })();
        }}
      />
    );
  }

  return (
    <List
      isLoading={loading}
      filtering={false}
      onSearchTextChange={setQuery}
      searchBarPlaceholder="Search Enpass entries and fields…"
      actions={
        <ActionPanel>
          <Action
            title="Reload Vault"
            icon={Icon.ArrowClockwise}
            onAction={() => load(true)}
            shortcut={cmdShortcut([], "r")}
          />
          <Action
            title="Open Enpass to Sync"
            icon={Icon.AppWindow}
            onAction={openEnpass}
            shortcut={cmdShortcut(["shift"], "o")}
          />
          <Action
            title="Export Snippets"
            icon={Icon.Download}
            onAction={() => void exportSnippets()}
            shortcut={cmdShortcut(["shift"], "s")}
          />
          <Action
            title="Create Login Entry"
            icon={Icon.Plus}
            shortcut={cmdShortcut([], "n")}
            onAction={() => launchCommand({ name: "create", type: LaunchType.UserInitiated })}
          />
        </ActionPanel>
      }
    >
      {error && !loading ? (
        <List.EmptyView
          icon={Icon.ExclamationMark}
          title="Could not read the Enpass vault"
          description={`${error}\n\nCheck the binary and vault folder in the extension preferences, and give Raycast Full Disk Access if the vault lives in Enpass's container. If enpasscli has lost its Keychain entry, unlock once from a terminal: enpasscli -biometric -vault "<vault folder>" dryrun`}
          actions={
            <ActionPanel>
              <Action title="Reload Vault" icon={Icon.ArrowClockwise} onAction={() => load(true)} />
              <Action
                title="Create Login Entry"
                icon={Icon.Plus}
                shortcut={cmdShortcut([], "n")}
                onAction={() => launchCommand({ name: "create", type: LaunchType.UserInitiated })}
              />
            </ActionPanel>
          }
        />
      ) : sections.length === 0 ? (
        <List.EmptyView
          icon={Icon.MagnifyingGlass}
          title="No matching entries"
          description={`Nothing in ${entries.length} entries matches “${query}”.`}
        />
      ) : (
        sections.map(({ entry, rows }) => (
          <List.Section key={entry.uuid} title={entry.title} subtitle={entry.subtitle ?? entry.category}>
            {rows.map(({ key, field, label, section }) => {
              const fieldId = fieldIdentifier(field);
              const optedIn = isOptedIn(policy, entry.uuid, fieldId);
              const optInEntry = findOptIn(policy, entry.uuid, fieldId);
              const agentAccess = findAgentAccess(agentPolicy, entry.uuid);
              return (
                <List.Item
                  key={key}
                  title={label}
                  subtitle={
                    section
                      ? `${section} · ${previewValue(field.value ?? "", !!field.sensitive) ?? ""}`
                      : previewValue(field.value ?? "", !!field.sensitive)
                  }
                  keywords={[entry.title, entry.subtitle ?? "", entry.category ?? "", label, section ?? ""].filter(
                    Boolean,
                  )}
                  icon={iconFor(field)}
                  accessories={[
                    ...(agentAccess ? [{ tag: "Mac agent: On" }] : []),
                    ...(agentAccess?.revocationPending
                      ? [{ tag: "Remote Vault: Revocation pending" }]
                      : []),
                    ...(agentAccess?.syncAllowed || optedIn
                      ? [{ tag: `Remote Vault: On${optInEntry?.env ? ` · ${optInEntry.env}` : ""}` }]
                      : []),
                    ...accessoriesFor(field),
                  ]}
                  actions={
                    <FieldActions
                      entry={entry}
                      field={field}
                      label={label}
                      onReload={() => {
                        load(true);
                        void loadRemotePolicy();
                        void loadAgentPolicy();
                      }}
                      remoteVaultOn={optedIn || !!agentAccess?.syncAllowed}
                      onToggleRemoteVault={() => toggleRemoteVault(entry, field, label)}
                      agentAccess={agentAccess}
                      onToggleAgentUseOnMac={() => toggleAgentUseOnMac(entry)}
                      onCopyRevocationCommand={() => copyRevocationCommand(entry)}
                      onExportSnippets={() => void exportSnippets()}
                      onFloatReference={() => void floatReference(entry)}
                    />
                  }
                />
              );
            })}
          </List.Section>
        ))
      )}
    </List>
  );
}

function iconFor(field: FieldView) {
  switch (field.type) {
    case "password":
      return Icon.Key;
    case "username":
    case "email":
      return Icon.Person;
    case "url":
      return Icon.Globe;
    case "totp":
      return Icon.Clock;
    case "note":
      return Icon.Text;
    default:
      return Icon.Tag;
  }
}

function accessoriesFor(field: FieldView): List.Item.Accessory[] {
  if (field.type === "totp" && field.value) {
    const code = totpCode(field.value);
    if (code) return [{ text: code, icon: Icon.Clock }];
  }
  return [];
}

/**
 * Deliberate reveal. Sensitive values never render in the list, so seeing one
 * on screen takes an explicit action (⌘⇧V) and opens a dedicated view that also
 * offers copy/paste.
 */
function RevealValue({
  entry,
  label,
  value,
  secret,
}: {
  entry: EntryView;
  label: string;
  value: string;
  secret: boolean;
}) {
  const { pop } = useNavigation();
  return (
    <Detail
      navigationTitle={`${entry.title} — ${label}`}
      markdown={`### ${label}\n\n\`\`\`\n${value}\n\`\`\`\n\n${entry.title}${entry.subtitle ? ` · ${entry.subtitle}` : ""}`}
      actions={
        <ActionPanel title={`${entry.title} — ${label}`}>
          <Action.CopyToClipboard
            title="Copy Value"
            content={value}
            concealed={false}
            shortcut={cmdShortcut([], "c")}
          />
          <Action.Paste title="Paste Value" content={value} />
          <Action
            title="Back"
            icon={Icon.ChevronLeft}
            onAction={pop}
            shortcut={cmdShortcut([], "backspace")}
          />
          <Action
            title="Create Login Entry"
            icon={Icon.Plus}
            shortcut={cmdShortcut([], "n")}
            onAction={() => launchCommand({ name: "create", type: LaunchType.UserInitiated })}
          />
        </ActionPanel>
      }
    />
  );
}

function FieldActions({
  entry,
  field,
  label,
  onReload,
  remoteVaultOn,
  onToggleRemoteVault,
  agentAccess,
  onToggleAgentUseOnMac,
  onCopyRevocationCommand,
  onExportSnippets,
  onFloatReference,
}: {
  entry: EntryView;
  field: FieldView;
  label: string;
  onReload: () => void;
  remoteVaultOn: boolean;
  onToggleRemoteVault: () => Promise<void>;
  agentAccess?: AgentAccessView;
  onToggleAgentUseOnMac: () => Promise<void>;
  onCopyRevocationCommand?: () => Promise<void>;
  onExportSnippets: () => void;
  onFloatReference: () => void;
}) {
  const secret = field.sensitive ?? false;
  const { push } = useNavigation();
  const currentValue =
    field.type === "totp" && field.value ? (totpCode(field.value) ?? field.totp_code ?? "") : (field.value ?? "");

  const copy = async (value: string, what: string) => {
    // Passwords copied from Search Enpass should be available in Raycast
    // Clipboard History, so they are deliberately not concealed.
    await Clipboard.copy(value, { concealed: false });
    await showToast({ title: `Copied ${what}`, message: entry.title });
  };

  return (
    <ActionPanel title={`${entry.title} — ${label}`}>
      <Action
        title={field.type === "totp" ? "Copy Current Code" : `Copy ${label}`}
        icon={Icon.Clipboard}
        onAction={() => copy(currentValue, field.type === "totp" ? "TOTP code" : label)}
      />
      <Action.Paste
        title={field.type === "totp" ? "Paste Current Code" : `Paste ${label}`}
        content={currentValue}
        onPaste={async () => showToast({ title: `Pasted ${label}`, message: entry.title })}
      />
      {process.platform === "darwin" ? (
        <Action
          title="Show Floating Reference"
          icon={Icon.Pin}
          shortcut={cmdShortcut(["shift"], "f")}
          onAction={onFloatReference}
        />
      ) : null}
      <Action
        title={agentAccess ? "Remove Agent Use on Mac" : "Allow Agent Use on Mac"}
        icon={agentAccess ? Icon.CheckCircle : Icon.Circle}
        shortcut={cmdShortcut(["shift"], "m")}
        onAction={() => void onToggleAgentUseOnMac()}
      />
      <Action
        title={remoteVaultOn ? REMOTE_VAULT_REMOVE_LABEL : REMOTE_VAULT_LABEL}
        icon={remoteVaultOn ? Icon.CheckCircle : Icon.Circle}
        shortcut={cmdShortcut(["shift"], "r")}
        onAction={() => void onToggleRemoteVault()}
      />
      {agentAccess?.revocationPending && onCopyRevocationCommand ? (
        <Action
          title="Copy Remote Vault Revocation Command"
          icon={Icon.ExclamationMark}
          onAction={() => void onCopyRevocationCommand()}
        />
      ) : null}
      {secret ? (
        <Action
          title="Show Value"
          icon={Icon.Eye}
          shortcut={cmdShortcut(["shift"], "v")}
          onAction={() => push(<RevealValue entry={entry} label={label} value={currentValue} secret={secret} />)}
        />
      ) : null}
      {entry.subtitle ? <Action.CopyToClipboard title="Copy Entry Username" content={entry.subtitle} /> : null}
      <Action.CopyToClipboard title="Copy Entry Title" content={entry.title} />
      <Action
        title="Reload Vault"
        icon={Icon.ArrowClockwise}
        shortcut={cmdShortcut([], "r")}
        onAction={onReload}
      />
      <Action
        title="Open Enpass to Sync"
        icon={Icon.AppWindow}
        shortcut={cmdShortcut(["shift"], "o")}
        onAction={openEnpass}
      />
      <Action
        title="Export Snippets"
        icon={Icon.Download}
        shortcut={cmdShortcut(["shift"], "s")}
        onAction={onExportSnippets}
      />
      <Action
        title="Edit Entry"
        icon={Icon.Pencil}
        shortcut={cmdShortcut(["shift"], "e")}
        onAction={() => push(<EditLogin entry={entry} onSaved={onReload} />)}
      />
      <Action
        title="Create Login Entry"
        icon={Icon.Plus}
        shortcut={cmdShortcut([], "n")}
        onAction={() => launchCommand({ name: "create", type: LaunchType.UserInitiated })}
      />
    </ActionPanel>
  );
}
