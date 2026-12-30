import {
  Action,
  ActionPanel,
  Clipboard,
  Form,
  Icon,
  Toast,
  getPreferenceValues,
  showHUD,
  showToast,
  useNavigation,
} from "@raycast/api";
import { useState } from "react";
import { editLoginEntry, type EntryView } from "./enpass";
import { loadPolicy, policyPathForPref, savePolicy } from "./agentExportCore";
import {
  MAC_OFF_SERVER_WARNING,
  REMOTE_VAULT_LABEL,
  accessChanged,
  agentPolicyPathForPref,
  attemptRemoteVaultRevocationExport,
  findAgentAccess,
  loadAgentAccessPolicy,
  normalizeOrigin,
  saveAgentAccessPolicy,
  setRemoteVaultAccess,
} from "./agentAccessPolicy";
import { cmdShortcut } from "./shortcuts";

type Values = { title: string; username: string; url: string; notes: string };

/**
 * In-command edit form. Pushed from the search list instead of launching a
 * separate command, so it works without the manifest knowing a new command and
 * the list refreshes immediately after saving.
 */
export function EditLogin({ entry, onSaved }: { entry: EntryView; onSaved?: () => void }) {
  const { pop } = useNavigation();
  const field = (type: string) => entry.fields.find((item) => item.type === type)?.value || "";
  const initial = {
    title: entry.title,
    username: entry.subtitle || field("username") || field("email"),
    password: field("password"),
    url: field("url"),
    notes: (entry.note || "").trim(),
  };
  const [password, setPassword] = useState(initial.password);
  const [reveal, setReveal] = useState(false);
  const [busy, setBusy] = useState(false);
  const prefs = getPreferenceValues<{ agentPolicyPath?: string; agentExportDir?: string; syncExportBinaryPath?: string }>();
  const policyPath = agentPolicyPathForPref(prefs.agentPolicyPath);
  const legacyPolicyPath = policyPathForPref(prefs.agentExportDir);
  const [initialAccess] = useState(() => {
    try {
      return findAgentAccess(loadAgentAccessPolicy(policyPath), entry.uuid);
    } catch {
      return undefined;
    }
  });
  const [allowAgentUse, setAllowAgentUse] = useState(initialAccess !== undefined);
  const [allowMacOffSync, setAllowMacOffSync] = useState(initialAccess?.syncAllowed ?? false);

  async function handleSubmit(values: Values) {
    const title = values.title.trim();
    const username = values.username.trim();
    const url = values.url.trim();
    const notes = values.notes.trim();
    if (!title) {
      await showToast({ style: Toast.Style.Failure, title: "A title is required" });
      return;
    }
    if ((initial.username && !username) || (initial.url && !url)) {
      await showToast({
        style: Toast.Style.Failure,
        title: "A field cannot be emptied here",
        message: "Enter a new value instead — enpasscli only replaces non-empty fields.",
      });
      return;
    }
    const passwordChanged = password !== initial.password;
    if (passwordChanged && !password) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Password cannot be emptied here",
        message: "Enter a new password or leave the old one untouched.",
      });
      return;
    }
    const notesChanged = notes !== initial.notes;
    let origin: string | undefined;
    if (allowAgentUse) {
      try {
        origin = normalizeOrigin(url);
      } catch (e) {
        await showToast({
          style: Toast.Style.Failure,
          title: "Site URL needed for agent access",
          message: e instanceof Error ? e.message : String(e),
        });
        return;
      }
    }
    const entryChanged =
      title !== initial.title ||
      username !== initial.username ||
      url !== initial.url ||
      passwordChanged ||
      notesChanged;
    const policyChanged =
      accessChanged(initialAccess, allowAgentUse, allowMacOffSync) ||
      (allowAgentUse &&
        initialAccess !== undefined &&
        (initialAccess.origin !== origin || initialAccess.title !== title));
    if (!entryChanged && !policyChanged) {
      await showHUD("No changes");
      pop();
      return;
    }

    setBusy(true);
    const toast = await showToast({ style: Toast.Style.Animated, title: "Updating entry" });
    try {
      if (entryChanged) {
        await editLoginEntry({
          uuid: entry.uuid,
          title,
          username,
          password: passwordChanged ? password : "",
          url,
          notes: notesChanged ? notes : "",
          clearNotes: notesChanged && !notes,
        });
      }
      let removalMessage: string | undefined;
      let removalClipboard: string | undefined;
      if (policyChanged) {
        const current = loadAgentAccessPolicy(policyPath);
        const legacyPolicy = loadPolicy(legacyPolicyPath);
        const wasSyncOn = findAgentAccess(current, entry.uuid)?.syncAllowed ?? false;
        const { agentPolicy: next, legacyPolicy: nextLegacy } = setRemoteVaultAccess(current, legacyPolicy, {
          uuid: entry.uuid,
          title,
          url,
          allowAgentUseOnMac: allowAgentUse,
          allowMacOffSync: allowAgentUse && allowMacOffSync,
        });
        saveAgentAccessPolicy(policyPath, next);
        savePolicy(legacyPolicyPath, nextLegacy);
        if (wasSyncOn && !(allowAgentUse && allowMacOffSync)) {
          const attempt = await attemptRemoteVaultRevocationExport(next, entry.uuid, {
            binaryPath: prefs.syncExportBinaryPath || undefined,
            title,
          });
          if (attempt.policy !== next) {
            saveAgentAccessPolicy(policyPath, attempt.policy);
          }
          removalMessage = attempt.message;
          removalClipboard = attempt.ok
            ? `scripts/apply-remote-vault-revocation.sh --uuid ${entry.uuid} --revocations ~/.agent-vault/sync/${entry.uuid}.revocations.json`
            : attempt.command;
        }
      }
      toast.hide();
      if (removalMessage) {
        if (removalClipboard) await Clipboard.copy(removalClipboard);
        await showToast({
          style: Toast.Style.Failure,
          title: "Remote Vault removal pending on Lightsail",
          message: removalMessage,
        });
      } else if (policyChanged) {
        const syncLabel = allowAgentUse && allowMacOffSync ? "Remote Vault (Mac-off sync to Lightsail): On" : "Remote Vault (Mac-off sync to Lightsail): Off";
        await showHUD(`Updated “${title}” · Agent use on Mac: ${allowAgentUse ? "On" : "Off"} · ${syncLabel}`);
      } else {
        await showHUD(`Updated “${title}”`);
      }
      onSaved?.();
      pop();
    } catch (e) {
      toast.style = Toast.Style.Failure;
      toast.title = "Could not update the entry";
      toast.message = e instanceof Error ? e.message : String(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Form
      isLoading={busy}
      navigationTitle={`Edit ${entry.title}`}
      actions={
        <ActionPanel>
          <Action.SubmitForm title="Save Changes" icon={Icon.Checkmark} onSubmit={handleSubmit} />
          <Action
            title={reveal ? "Hide Password" : "Show Password"}
            icon={Icon.Eye}
            shortcut={cmdShortcut(["shift"], "p")}
            onAction={() => setReveal((value) => !value)}
          />
        </ActionPanel>
      }
    >
      <Form.TextField id="title" title="Title" defaultValue={initial.title} placeholder="Where this login is used" autoFocus />
      <Form.TextField id="username" title="Username" defaultValue={initial.username} placeholder="Email or username" />
      {reveal ? (
        <Form.TextField id="password" title="Password" value={password} onChange={setPassword} placeholder="Leave unchanged" />
      ) : (
        <Form.PasswordField id="password" title="Password" value={password} onChange={setPassword} placeholder="Leave unchanged" />
      )}
      <Form.Checkbox
        id="reveal"
        title="Show password"
        label="Reveal what I am typing"
        value={reveal}
        onChange={setReveal}
      />
      <Form.TextField id="url" title="URL" defaultValue={initial.url} placeholder="https://…" />
      <Form.Checkbox
        id="allowAgentUse"
        title="Allow Agent Use on Mac"
        label="Expose this login to the agent (Muse or OpenCode) for website-login fill+submit on this Mac using the URL's exact site origin. Default off."
        value={allowAgentUse}
        onChange={(value) => {
          setAllowAgentUse(value);
          if (!value) setAllowMacOffSync(false);
        }}
      />
      {allowAgentUse ? (
        <Form.Checkbox
          id="allowMacOffSync"
          title={REMOTE_VAULT_LABEL}
          label={`Sets sync_allowed + mac_off_allowed + the legacy Remote Vault opt-in together; turning it off clears all three, marks the item revoked in the Mac policy (pending signed revocation), and does not delete the Lightsail copy until that revocation is applied on Lightsail. ${MAC_OFF_SERVER_WARNING}`}
          value={allowMacOffSync}
          onChange={setAllowMacOffSync}
        />
      ) : (
        <Form.Description text={`${REMOTE_VAULT_LABEL}: off. Turn on “Allow Agent Use on Mac” first; Remote Vault can only be enabled after that.`} />
      )}
      <Form.TextArea id="notes" title="Notes" defaultValue={initial.notes} placeholder="Optional notes" />
    </Form>
  );
}
