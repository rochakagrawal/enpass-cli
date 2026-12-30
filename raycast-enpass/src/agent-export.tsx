/* eslint-disable @raycast/prefer-title-case */
import {
  Action,
  ActionPanel,
  Alert,
  Detail,
  Form,
  Icon,
  List,
  Toast,
  confirmAlert,
  getPreferenceValues,
  showToast,
  useNavigation,
} from "@raycast/api";
import * as fs from "fs";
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
  runBatchApprovalHelper,
  savePolicy,
  secretKey,
  timeoutValidationError,
} from "./agentExportCore";
import {
  DryRunResult,
  SYNC_SETUP_GUIDANCE,
  SshTransport,
  SyncPreferences,
  SyncState,
  dryRunSync,
  fetchVaultCertificate,
  loadSyncState,
  parseSyncConfig,
  revokeExportWithSync,
  syncNow,
  syncStatePathForPref,
  testSyncConnection,
} from "./agentSyncCore";
import { cmdShortcut } from "./shortcuts";

type ExportPrefs = SyncPreferences & {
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

const EMPTY_SYNC_STATE: SyncState = { version: 1, pending_deletes: [] };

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
    syncStatePath: syncStatePathForPref(prefs.agentExportDir),
    certPath: prefs.vaultCertPath?.trim() || DEFAULT_CERT_PATH,
  };
}

function syncSetupMessage(errors: string[], identityFile: string, identityMissing: boolean): string {
  const issues = [...errors];
  if (identityFile && identityMissing) issues.push(`SSH identity file not found: ${identityFile}`);
  return issues.length > 0 ? `${issues.join("; ")}. ${SYNC_SETUP_GUIDANCE}` : SYNC_SETUP_GUIDANCE;
}

export default function Command() {
  const prefs = getPreferenceValues<ExportPrefs>();
  const paths = useMemo(() => getPaths(prefs), [prefs]);
  const parsedSync = useMemo(() => parseSyncConfig(prefs), [prefs]);
  const syncConfig = parsedSync.config;
  const syncErrors = parsedSync.errors;
  const identityMissing = syncConfig.identityFile !== "" && !fs.existsSync(syncConfig.identityFile);
  const { push } = useNavigation();

  const [entries, setEntries] = useState<MetadataEntry[]>([]);
  const [policy, setPolicy] = useState<ExportPolicy>(EMPTY_POLICY);
  const [manifest, setManifest] = useState<ExportManifest>(EMPTY_MANIFEST);
  const [fingerprint, setFingerprint] = useState<string>();
  const [syncState, setSyncState] = useState<SyncState>(EMPTY_SYNC_STATE);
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

  const reloadSyncState = useCallback(async () => {
    try {
      setSyncState(loadSyncState(paths.syncStatePath));
    } catch (e) {
      setSyncState(EMPTY_SYNC_STATE);
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not read remote sync state",
        message: e instanceof Error ? e.message : String(e),
      });
    }
  }, [paths.syncStatePath]);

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
    await Promise.all([loadMetadata(), reloadPolicy(), reloadManifest(), reloadCert(), reloadSyncState()]);
  }, [loadMetadata, reloadPolicy, reloadManifest, reloadCert, reloadSyncState]);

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
        setManifest(result.manifest);
        if (!syncConfig.enabled) {
          await showToast({
            style: Toast.Style.Success,
            title: `Exported ${result.exported.length} encrypted item(s) locally`,
            message: "Remote sync is disabled — export kept local-only.",
          });
        } else if (!syncConfig.syncAfterExport) {
          await showToast({
            style: Toast.Style.Success,
            title: `Exported ${result.exported.length} encrypted item(s) locally`,
            message: "Sync after export is off — run Sync Now when ready.",
          });
        } else if (syncErrors.length > 0 || identityMissing) {
          await showToast({
            style: Toast.Style.Failure,
            title: `Exported ${result.exported.length} encrypted item(s) locally; remote sync not configured`,
            message: syncSetupMessage(syncErrors, syncConfig.identityFile, identityMissing),
          });
        } else {
          try {
            const syncResult = await syncNow({
              config: syncConfig,
              transport: new SshTransport(syncConfig),
              exportDir: paths.exportDir,
              manifestPath: paths.manifestPath,
              statePath: paths.syncStatePath,
            });
            setSyncState(syncResult.state);
            if (syncResult.ok) {
              await showToast({
                style: Toast.Style.Success,
                title: `Exported and synced ${result.exported.length} encrypted item(s)`,
                message: `Local ${paths.exportDir} · Remote ${syncConfig.user}@${syncConfig.host}:${syncConfig.remoteDir}`,
              });
            } else {
              await showToast({
                style: Toast.Style.Failure,
                title: "Exported locally; remote sync failed",
                message: `Local export kept at ${paths.exportDir}. ${syncResult.error ?? "Remote sync failed"}. ${SYNC_SETUP_GUIDANCE}`,
              });
            }
          } catch (e) {
            await showToast({
              style: Toast.Style.Failure,
              title: "Exported locally; remote sync failed",
              message: `Local export kept at ${paths.exportDir}. ${e instanceof Error ? e.message : String(e)}. ${SYNC_SETUP_GUIDANCE}`,
            });
          }
        }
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

  async function handleSyncNow() {
    if (!syncConfig.enabled) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Remote sync is disabled",
        message: "Enable “Enable Lightsail remote sync” in extension preferences.",
      });
      return;
    }
    if (syncErrors.length > 0 || identityMissing) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Remote sync is not configured",
        message: syncSetupMessage(syncErrors, syncConfig.identityFile, identityMissing),
      });
      return;
    }
    setBusy(true);
    try {
      const result = await syncNow({
        config: syncConfig,
        transport: new SshTransport(syncConfig),
        exportDir: paths.exportDir,
        manifestPath: paths.manifestPath,
        statePath: paths.syncStatePath,
      });
      setSyncState(result.state);
      if (result.ok) {
        await showToast({
          style: Toast.Style.Success,
          title: "Remote sync complete",
          message: `Uploaded ${result.uploaded.length} file(s); deleted ${result.deleted.length} pending remote file(s) at ${syncConfig.user}@${syncConfig.host}:${syncConfig.remoteDir}`,
        });
      } else {
        await showToast({
          style: Toast.Style.Failure,
          title: "Remote sync failed",
          message: `${result.error ?? "Remote sync failed"}. ${SYNC_SETUP_GUIDANCE}`,
        });
      }
    } catch (e) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Remote sync failed",
        message: `${e instanceof Error ? e.message : String(e)}. ${SYNC_SETUP_GUIDANCE}`,
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleDryRun() {
    try {
      const plan = dryRunSync({
        config: syncConfig,
        exportDir: paths.exportDir,
        manifestPath: paths.manifestPath,
        statePath: paths.syncStatePath,
      });
      push(<SyncPlanDetail plan={plan} />);
    } catch (e) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Dry run failed",
        message: `${e instanceof Error ? e.message : String(e)}. ${syncErrors.length > 0 || !syncConfig.host ? SYNC_SETUP_GUIDANCE : ""}`,
      });
    }
  }

  async function handleTestConnection() {
    if (syncErrors.length > 0 || identityMissing) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Remote connection not configured",
        message: syncSetupMessage(syncErrors, syncConfig.identityFile, identityMissing),
      });
      return;
    }
    setBusy(true);
    try {
      const result = await testSyncConnection({
        config: syncConfig,
        transport: new SshTransport(syncConfig),
      });
      if (result.ok) {
        await showToast({ style: Toast.Style.Success, title: "Remote connection OK", message: result.message });
      } else {
        await showToast({
          style: Toast.Style.Failure,
          title: "Remote connection failed",
          message: `${result.message}. ${SYNC_SETUP_GUIDANCE}`,
        });
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleFetchVaultCertificate() {
    if (syncErrors.length > 0 || identityMissing) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Cannot fetch vault certificate",
        message: syncSetupMessage(syncErrors, syncConfig.identityFile, identityMissing),
      });
      return;
    }
    setBusy(true);
    try {
      const result = await fetchVaultCertificate({
        config: syncConfig,
        transport: new SshTransport(syncConfig),
        localCertPath: paths.certPath,
      });
      setFingerprint(result.fingerprint);
      await showToast({
        style: Toast.Style.Success,
        title: "Public vault.crt fetched",
        message: `Saved to ${result.localPath} · ${result.fingerprint}`,
      });
    } catch (e) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not fetch public vault.crt",
        message: `${e instanceof Error ? e.message : String(e)}. ${SYNC_SETUP_GUIDANCE}`,
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(exported: { slug: string; item: string; field: string; file: string }) {
    const confirmed = await confirmAlert({
      title: "Delete local and remote export?",
      message: `Delete BOTH local and remote (Lightsail) encrypted .cms for “${exported.item} / ${exported.field}” (${exported.file}) and remove it from the manifest? If remote is unreachable, local is deleted now and the remote delete is queued for retry by Sync Now.`,
      primaryAction: { title: "Delete Local + Remote", style: Alert.ActionStyle.Destructive },
    });
    if (!confirmed) return;
    setBusy(true);
    try {
      const result = await revokeExportWithSync({
        manifestPath: paths.manifestPath,
        exportDir: paths.exportDir,
        slug: exported.slug,
        statePath: paths.syncStatePath,
        sync: { config: syncConfig, transport: new SshTransport(syncConfig) },
      });
      setManifest(result.manifest);
      try {
        setSyncState(loadSyncState(paths.syncStatePath));
      } catch {
        /* state reload is best effort; result below reports status */
      }
      if (result.remoteDeleted) {
        await showToast({
          style: Toast.Style.Success,
          title: "Export revoked locally and remotely",
          message: `Deleted local ${exported.slug}.cms and remote ${result.remotePath}`,
        });
      } else if (result.pendingRemoteDelete) {
        await showToast({
          style: Toast.Style.Failure,
          title: "Export revoked locally; remote delete pending",
          message: `Local .cms deleted and manifest updated. Pending remote delete ${result.remotePath} will retry on Sync Now${result.syncError ? ` (${result.syncError})` : ""}. ${SYNC_SETUP_GUIDANCE}`,
        });
      } else {
        await showToast({
          style: Toast.Style.Success,
          title: "Export revoked locally",
          message: syncConfig.enabled
            ? `Deleted local ${exported.slug}.cms and manifest entry; remote sync was not attempted.`
            : `Deleted local ${exported.slug}.cms and manifest entry. Remote sync disabled; if a remote copy exists delete /home/ubuntu/.agent-vault/${exported.file} manually.`,
        });
      }
    } catch (e) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Could not revoke export",
        message: e instanceof Error ? e.message : String(e),
      });
    } finally {
      setBusy(false);
    }
  }

  const commonActionItems = [
    <Action
      key="export"
      title="Export Opted-In Items (Touch ID)"
      icon={Icon.Upload}
      shortcut={cmdShortcut(["shift"], "e")}
      onAction={() => void handleExport()}
    />,
    <Action key="sync-now" title="Sync Now" icon={Icon.Globe} onAction={() => void handleSyncNow()} />,
    <Action
      key="dry-run"
      title="Dry Run Sync (List Uploads/Deletes)"
      icon={Icon.Eye}
      onAction={() => void handleDryRun()}
    />,
    <Action
      key="test-connection"
      title="Test Connection"
      icon={Icon.CheckCircle}
      onAction={() => void handleTestConnection()}
    />,
    <Action
      key="fetch-cert"
      title="Fetch Public Vault Certificate"
      icon={Icon.Key}
      onAction={() => void handleFetchVaultCertificate()}
    />,
    <Action
      key="reload"
      title="Reload Metadata / Policy"
      icon={Icon.ArrowClockwise}
      shortcut={cmdShortcut([], "r")}
      onAction={() => void refreshAll()}
    />,
    fingerprint ? (
      <Action.CopyToClipboard key="copy-fingerprint" title="Copy Cert Fingerprint" content={fingerprint} />
    ) : null,
  ];
  const commonActions = <ActionPanel>{commonActionItems}</ActionPanel>;

  const pendingDeleteCount = syncState.pending_deletes.length;
  const lastSync = syncState.last_sync;
  const syncConfigured = parsedSync.configured && !identityMissing;
  const syncStatusTitle = !syncConfig.enabled
    ? "Remote sync disabled (local-only)"
    : !syncConfigured
      ? "Remote sync not configured"
      : "Remote sync enabled";
  const syncStatusSubtitle = !syncConfig.enabled
    ? `Enable “Enable Lightsail remote sync” in extension preferences. ${SYNC_SETUP_GUIDANCE}`
    : !syncConfigured
      ? syncSetupMessage(syncErrors, syncConfig.identityFile, identityMissing)
      : `${syncConfig.user}@${syncConfig.host}:${syncConfig.port} → ${syncConfig.remoteDir}${
          syncConfig.identityFile ? ` · key ${syncConfig.identityFile}` : ""
        }${
          lastSync
            ? ` · Last sync ${lastSync.ok ? "OK" : "FAILED"} at ${lastSync.at}${lastSync.error ? ` (${lastSync.error})` : ""}`
            : " · Not synced yet"
        }${pendingDeleteCount > 0 ? ` · Pending remote deletes: ${pendingDeleteCount}` : ""}`;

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
          <List.Section title="Remote Sync (Lightsail)">
            <List.Item
              id="remote-sync-status"
              title={syncStatusTitle}
              subtitle={syncStatusSubtitle}
              icon={pendingDeleteCount > 0 ? Icon.ExclamationMark : syncConfigured ? Icon.Globe : Icon.Lock}
              accessories={[
                {
                  tag: !syncConfig.enabled
                    ? "Remote sync: Off"
                    : pendingDeleteCount > 0
                      ? `Pending deletes: ${pendingDeleteCount}`
                      : lastSync
                        ? `Last sync: ${lastSync.ok ? "OK" : "Failed"}`
                        : "Not synced yet",
                },
              ]}
              actions={<ActionPanel>{commonActionItems}</ActionPanel>}
            />
            {syncState.pending_deletes.map((pending) => (
              <List.Item
                key={`pending-${pending.file}`}
                id={`pending-${pending.file}`}
                title={`Pending remote delete: ${pending.file}`}
                subtitle={`Requested ${pending.requested_at} · will retry on Sync Now`}
                icon={Icon.ExclamationMark}
                accessories={[{ tag: "Pending Remote Delete" }]}
                actions={<ActionPanel>{commonActionItems}</ActionPanel>}
              />
            ))}
          </List.Section>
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
                        title="Revoke Export (Local + Remote)"
                        icon={Icon.Trash}
                        style={Action.Style.Destructive}
                        onAction={() => void handleRevoke(exported)}
                      />
                      <Action.CopyToClipboard
                        title="Copy Lightsail Remote Path"
                        content={`/home/ubuntu/.agent-vault/${exported.file}`}
                      />
                      {commonActionItems}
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
                        {commonActionItems}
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

function SyncPlanDetail({ plan }: { plan: DryRunResult }) {
  const { pop } = useNavigation();
  const uploads = plan.uploads.length > 0 ? plan.uploads.map((file) => `- \`${file}\``).join("\n") : "- None";
  const deletes = plan.deletes.length > 0 ? plan.deletes.map((file) => `- \`${file}\``).join("\n") : "- None";
  const markdown = `# Remote Sync Dry Run

Host: \`${plan.user}@${plan.host}:${plan.port}\`
Remote dir: \`${plan.remoteDir}\`

## Would upload (encrypted .cms + metadata manifest only)
${uploads}

## Would delete (pending remote revocations)
${deletes}

_No local or remote files were changed._
`;
  return (
    <Detail
      navigationTitle="Remote Sync Dry Run"
      markdown={markdown}
      actions={
        <ActionPanel>
          <Action title="Back" icon={Icon.ChevronLeft} onAction={pop} />
        </ActionPanel>
      }
    />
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
