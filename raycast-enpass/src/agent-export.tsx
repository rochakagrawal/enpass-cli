/* eslint-disable @raycast/prefer-title-case */
import {
  Action,
  ActionPanel,
  Form,
  Icon,
  List,
  Toast,
  getPreferenceValues,
  showToast,
  useNavigation,
} from "@raycast/api";
import * as path from "path";
import { useCallback, useEffect, useMemo, useState } from "react";
import { MetadataEntry, MetadataField, runEnpass, runEnpassMetadata } from "./enpass";
import {
  DEFAULT_AGENT_LABEL,
  DEFAULT_APPROVAL_HELPER_PATH,
  DEFAULT_CERT_PATH,
  DEFAULT_EXPORT_DIR,
  DEFAULT_EXPORT_REASON,
  DEFAULT_LIGHTSAIL_DESTINATION,
  DEFAULT_OPENSSL_PATH,
  DEFAULT_OPT_IN_ALLOWED_COMMANDS,
  DEFAULT_OPT_IN_TIMEOUT_SECONDS,
  ExportManifest,
  ExportPolicy,
  PolicyEntry,
  allowedCommandsValidationError,
  certFingerprint,
  defaultEnvName,
  envValidationError,
  expandHome,
  exportOptedInItems,
  fieldIdentifier,
  loadManifest,
  loadPolicy,
  normalizeAllowedCommands,
  policyPathForPref,
  removeOptIn,
  revokeExport,
  runBatchApprovalHelper,
  savePolicy,
  secretKey,
  timeoutValidationError,
} from "./agentExportCore";

type ExportPrefs = {
  binaryPath: string;
  vaultPath: string;
  vaultCertPath?: string;
  agentExportDir?: string;
  agentLabel?: string;
  lightsailDestination?: string;
  exportReason?: string;
  approvalHelperPath?: string;
  opensslPath?: string;
};

const EMPTY_POLICY: ExportPolicy = { version: 1, items: [] };
const EMPTY_MANIFEST: ExportManifest = {
  version: 1,
  agent: DEFAULT_AGENT_LABEL,
  destination: DEFAULT_LIGHTSAIL_DESTINATION,
  exports: [],
};

function fieldLabel(field: MetadataField): string {
  return fieldIdentifier(field);
}

function getPaths(prefs: ExportPrefs) {
  const exportDir = expandHome(prefs.agentExportDir?.trim() || DEFAULT_EXPORT_DIR);
  return {
    exportDir,
    policyPath: policyPathForPref(prefs.agentExportDir),
    manifestPath: path.join(exportDir, "exported.json"),
    certPath: prefs.vaultCertPath?.trim() || DEFAULT_CERT_PATH,
  };
}

export default function Command() {
  const prefs = getPreferenceValues<ExportPrefs>();
  const paths = useMemo(() => getPaths(prefs), [prefs]);
  const { push } = useNavigation();

  const [entries, setEntries] = useState<MetadataEntry[]>([]);
  const [policy, setPolicy] = useState<ExportPolicy>(EMPTY_POLICY);
  const [manifest, setManifest] = useState<ExportManifest>(EMPTY_MANIFEST);
  const [fingerprint, setFingerprint] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  const reloadPolicy = useCallback(async () => {
    try {
      setPolicy(loadPolicy(paths.policyPath));
    } catch (e) {
      setPolicy(EMPTY_POLICY);
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not read opt-in policy",
        message: e instanceof Error ? e.message : String(e),
      });
    }
  }, [paths.policyPath]);

  const reloadManifest = useCallback(async () => {
    try {
      setManifest(loadManifest(paths.manifestPath));
    } catch (e) {
      setManifest(EMPTY_MANIFEST);
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not read exported manifest",
        message: e instanceof Error ? e.message : String(e),
      });
    }
  }, [paths.manifestPath]);

  const reloadCert = useCallback(async () => {
    try {
      setFingerprint(certFingerprint(paths.certPath));
    } catch {
      setFingerprint(undefined);
    }
  }, [paths.certPath]);

  const loadMetadata = useCallback(async () => {
    setLoading(true);
    setError(undefined);
    try {
      setEntries(await runEnpassMetadata());
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      setError(message);
      await showToast({ style: Toast.Style.Failure, title: "Could not load Enpass metadata", message });
    } finally {
      setLoading(false);
    }
  }, []);

  const refreshAll = useCallback(async () => {
    await Promise.all([loadMetadata(), reloadPolicy(), reloadManifest(), reloadCert()]);
  }, [loadMetadata, reloadPolicy, reloadManifest, reloadCert]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const policyByKey = useMemo(() => {
    const map = new Map<string, PolicyEntry>();
    for (const item of policy.items) map.set(`${item.item_uuid}\u0000${item.field}`, item);
    return map;
  }, [policy]);

  async function optOut(entry: MetadataEntry, field: MetadataField) {
    const fieldId = fieldIdentifier(field);
    try {
      const next = savePolicy(paths.policyPath, removeOptIn(policy, entry.uuid, fieldId));
      setPolicy(next);
      await showToast({
        style: Toast.Style.Success,
        title: "Opted out",
        message: `${entry.title} / ${fieldLabel(field)}`,
      });
    } catch (e) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not update opt-in policy",
        message: e instanceof Error ? e.message : String(e),
      });
    }
  }

  async function handleExport() {
    if (policy.items.length === 0) {
      await showToast({
        style: Toast.Style.Failure,
        title: "No fields opted in",
        message: "Opt in at least one item/field before exporting.",
      });
      return;
    }
    setBusy(true);
    try {
      const result = await exportOptedInItems({
        policyPath: paths.policyPath,
        manifestPath: paths.manifestPath,
        exportDir: paths.exportDir,
        certPath: paths.certPath,
        opensslPath: prefs.opensslPath?.trim() || DEFAULT_OPENSSL_PATH,
        agent: prefs.agentLabel?.trim() || DEFAULT_AGENT_LABEL,
        destination: prefs.lightsailDestination?.trim() || DEFAULT_LIGHTSAIL_DESTINATION,
        reason: prefs.exportReason?.trim() || DEFAULT_EXPORT_REASON,
        approve: (payload) =>
          runBatchApprovalHelper(prefs.approvalHelperPath?.trim() || DEFAULT_APPROVAL_HELPER_PATH, payload),
        loadSecrets: async (optedIn) => {
          // Only called after the single batch Touch ID approval succeeds.
          const all = await runEnpass();
          const map = new Map<string, string>();
          for (const entry of all) {
            for (const field of entry.fields) {
              if (field.type === "section") continue;
              const fieldId = fieldIdentifier(field);
              const isOptedIn = optedIn.some((item) => item.item_uuid === entry.uuid && item.field === fieldId);
              if (!isOptedIn) continue;
              if (typeof field.value === "string") {
                map.set(secretKey(entry.uuid, fieldId), field.value);
              }
            }
            const noteFieldId = fieldIdentifier({ type: "note", label: "Notes" });
            if (entry.note && optedIn.some((item) => item.item_uuid === entry.uuid && item.field === noteFieldId)) {
              map.set(secretKey(entry.uuid, noteFieldId), entry.note);
            }
          }
          return map;
        },
      });
      if (!result.approved) {
        await showToast({
          style: Toast.Style.Failure,
          title: "Export not approved",
          message: result.approval_reason || "Touch ID approval was denied or cancelled.",
        });
      } else {
        await showToast({
          style: Toast.Style.Success,
          title: `Exported ${result.exported.length} encrypted item(s)`,
          message: `Saved locally to ${paths.exportDir}; Lightsail target /home/ubuntu/.agent-vault/<slug>.cms`,
        });
        setManifest(result.manifest);
      }
    } catch (e) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Export failed",
        message: e instanceof Error ? e.message : String(e),
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(slug: string) {
    try {
      const result = revokeExport({
        manifestPath: paths.manifestPath,
        exportDir: paths.exportDir,
        slug,
      });
      setManifest(result.manifest);
      await showToast({
        style: Toast.Style.Success,
        title: "Export revoked locally",
        message: `Deleted ${slug}.cms and removed manifest entry. If synced to Lightsail, also delete ${result.remotePath}`,
      });
    } catch (e) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not revoke export",
        message: e instanceof Error ? e.message : String(e),
      });
    }
  }

  const commonActions = (
    <ActionPanel>
      <Action
        title="Export Opted-In Items (Touch ID)"
        icon={Icon.Upload}
        shortcut={{ modifiers: ["cmd", "shift"], key: "e" }}
        onAction={() => void handleExport()}
      />
      <Action
        title="Reload Metadata / Policy"
        icon={Icon.ArrowClockwise}
        shortcut={{ modifiers: ["cmd"], key: "r" }}
        onAction={() => void refreshAll()}
      />
      {fingerprint ? <Action.CopyToClipboard title="Copy Cert Fingerprint" content={fingerprint} /> : null}
    </ActionPanel>
  );

  const lastExportTitle = manifest.last_export
    ? `Exported to Lightsail (${manifest.exports.length}) · last ${manifest.last_export.at}`
    : `Exported to Lightsail (${manifest.exports.length})`;

  return (
    <List
      isLoading={loading || busy}
      filtering
      searchBarPlaceholder="Search Enpass items / fields (metadata only, values never shown)…"
      actions={commonActions}
    >
      {error && !loading ? (
        <List.EmptyView
          icon={Icon.ExclamationMark}
          title="Could not read Enpass metadata"
          description={error}
          actions={
            <ActionPanel>
              <Action title="Retry" icon={Icon.ArrowClockwise} onAction={() => void refreshAll()} />
            </ActionPanel>
          }
        />
      ) : (
        <>
          <List.Section title={lastExportTitle}>
            {manifest.exports.length === 0 ? (
              <List.Item
                title="No exports yet"
                subtitle={`Default deny · destination ${prefs.lightsailDestination || DEFAULT_LIGHTSAIL_DESTINATION}`}
                icon={Icon.Document}
                actions={commonActions}
              />
            ) : (
              manifest.exports.map((exported) => (
                <List.Item
                  key={`export-${exported.slug}`}
                  id={`export-${exported.slug}`}
                  title={`${exported.item} — ${exported.field}`}
                  subtitle={`${exported.file} → ${exported.env} · ${exported.exported_at} · ${exported.cert_fingerprint}`}
                  icon={Icon.Document}
                  accessories={[{ tag: "Exported" }]}
                  actions={
                    <ActionPanel>
                      <Action
                        title="Revoke Export (Delete Local CMS)"
                        icon={Icon.Trash}
                        style={Action.Style.Destructive}
                        onAction={() => void handleRevoke(exported.slug)}
                      />
                      <Action.CopyToClipboard
                        title="Copy Lightsail Remote Path"
                        content={`/home/ubuntu/.agent-vault/${exported.file}`}
                      />
                      {commonActions}
                    </ActionPanel>
                  }
                />
              ))
            )}
          </List.Section>
          <List.Section
            title={`Opt-in Enpass fields (metadata only) · ${policy.items.length} opted in · cert ${fingerprint ?? "not loaded"}`}
          >
            {entries.flatMap((entry) =>
              entry.fields.map((field, index) => {
                const fieldId = fieldIdentifier(field);
                const key = `${entry.uuid}\u0000${fieldId}`;
                const opted = policyByKey.get(key);
                return (
                  <List.Item
                    key={`${entry.uuid}-${index}`}
                    id={`${entry.uuid}-${index}`}
                    title={`${entry.title} — ${fieldLabel(field)}`}
                    subtitle={`${entry.category ?? "Enpass"} · ${field.type}${field.sensitive ? " · sensitive" : ""}`}
                    icon={opted ? Icon.LockUnlocked : Icon.Lock}
                    accessories={[
                      { tag: opted ? `Opted in · ${opted.env}` : "Not opted in" },
                      ...(opted ? [{ text: `${opted.timeout_seconds}s` }] : []),
                    ]}
                    actions={
                      <ActionPanel>
                        {opted ? (
                          <Action
                            title="Opt Out of Agent Export"
                            icon={Icon.Lock}
                            style={Action.Style.Destructive}
                            onAction={() => void optOut(entry, field)}
                          />
                        ) : (
                          <Action
                            title="Opt In for Agent Export…"
                            icon={Icon.LockUnlocked}
                            onAction={() =>
                              push(
                                <AgentExportOptInForm
                                  entry={entry}
                                  field={field}
                                  existing={undefined}
                                  policyPath={paths.policyPath}
                                  defaultCommands={DEFAULT_OPT_IN_ALLOWED_COMMANDS.join("\n")}
                                  onSaved={async () => {
                                    await reloadPolicy();
                                  }}
                                />,
                              )
                            }
                          />
                        )}
                        {opted ? (
                          <Action
                            title="Edit Opt-In (Env / Commands / Timeout)…"
                            icon={Icon.Pencil}
                            onAction={() =>
                              push(
                                <AgentExportOptInForm
                                  entry={entry}
                                  field={field}
                                  existing={opted}
                                  policyPath={paths.policyPath}
                                  defaultCommands={DEFAULT_OPT_IN_ALLOWED_COMMANDS.join("\n")}
                                  onSaved={async () => {
                                    await reloadPolicy();
                                  }}
                                />,
                              )
                            }
                          />
                        ) : null}
                        {commonActions}
                      </ActionPanel>
                    }
                  />
                );
              }),
            )}
          </List.Section>
        </>
      )}
    </List>
  );
}

function AgentExportOptInForm({
  entry,
  field,
  existing,
  policyPath,
  defaultCommands,
  onSaved,
}: {
  entry: MetadataEntry;
  field: MetadataField;
  existing?: PolicyEntry;
  policyPath: string;
  defaultCommands: string;
  onSaved: () => Promise<void> | void;
}) {
  const { pop } = useNavigation();
  const fieldId = fieldIdentifier(field);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(values: { env: string; commands: string; timeout: string }) {
    const env = values.env.trim();
    const allowedCommands = normalizeAllowedCommands(values.commands);
    const timeout = Number(values.timeout.trim());
    const errors: string[] = [];
    const envError = envValidationError(env);
    if (envError) errors.push(envError);
    const commandsError = allowedCommandsValidationError(allowedCommands);
    if (commandsError) errors.push(commandsError);
    const timeoutError = timeoutValidationError(timeout);
    if (timeoutError) errors.push(timeoutError);
    if (errors.length > 0) {
      await showToast({ style: Toast.Style.Failure, title: "Invalid opt-in policy", message: errors.join("; ") });
      return;
    }
    setBusy(true);
    try {
      const current = loadPolicy(policyPath);
      const nextEntry: PolicyEntry = {
        item_uuid: entry.uuid,
        title: entry.title,
        field: fieldId,
        env,
        allowed_commands: allowedCommands,
        timeout_seconds: timeout,
      };
      const next = savePolicy(policyPath, {
        version: 1,
        items: [
          ...current.items.filter((item) => !(item.item_uuid === entry.uuid && item.field === fieldId)),
          nextEntry,
        ],
      });
      await onSaved();
      await showToast({
        style: Toast.Style.Success,
        title: "Opted in",
        message: `${entry.title} / ${fieldLabel(field)} → ${next.items.length} opted in`,
      });
      pop();
    } catch (e) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not save opt-in",
        message: e instanceof Error ? e.message : String(e),
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Form
      isLoading={busy}
      navigationTitle={`Opt in: ${entry.title} / ${fieldLabel(field)}`}
      actions={
        <ActionPanel>
          <Action.SubmitForm title="Save Opt-In" icon={Icon.Checkmark} onSubmit={handleSubmit} />
          <Action title="Cancel" icon={Icon.XMarkCircle} onAction={pop} />
        </ActionPanel>
      }
    >
      <Form.Description
        title="Enpass item (metadata only)"
        text={`${entry.title}\nUUID: ${entry.uuid}\nField: ${fieldLabel(field)} (${field.type})\nNo secret value is shown or stored in policy.`}
      />
      <Form.TextField
        id="env"
        title="Env var name"
        defaultValue={existing?.env ?? defaultEnvName(entry.title, fieldId)}
        placeholder="AIRLABS_API_KEY"
        autoFocus
      />
      <Form.TextArea
        id="commands"
        title="Allowed commands (one per line)"
        defaultValue={existing?.allowed_commands.join("\n") ?? defaultCommands}
        placeholder="/opt/homebrew/bin/python3"
      />
      <Form.TextField
        id="timeout"
        title="Timeout (seconds)"
        defaultValue={String(existing?.timeout_seconds ?? DEFAULT_OPT_IN_TIMEOUT_SECONDS)}
        placeholder="30"
      />
      <Form.Description
        title="Default deny"
        text="Only explicitly opted-in fields are exported. Export requires one Touch ID batch approval. Policy stores metadata only (no secret values)."
      />
    </Form>
  );
}
