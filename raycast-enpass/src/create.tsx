import {
  Action,
  ActionPanel,
  Clipboard,
  Form,
  Icon,
  Toast,
  getPreferenceValues,
  popToRoot,
  showHUD,
  showToast,
  useNavigation,
} from "@raycast/api";
import { randomInt } from "crypto";
import { useEffect, useState } from "react";
import { ClipboardHistoryPicker } from "./ClipboardHistoryPicker";
import { WindowsUnlockForm } from "./WindowsUnlockForm";
import { createLoginEntry, openEnpass, runEnpassOnce } from "./enpass";
import { loadPolicy, parseCreatedEntryUuid, policyPathForPref, savePolicy } from "./agentExportCore";
import {
  MAC_OFF_SERVER_WARNING,
  REMOTE_VAULT_LABEL,
  agentPolicyPathForPref,
  loadAgentAccessPolicy,
  normalizeOrigin,
  saveAgentAccessPolicy,
  setRemoteVaultAccess,
} from "./agentAccessPolicy";
import { cmdShortcut } from "./shortcuts";

const LOWER = "abcdefghijkmnopqrstuvwxyz";
const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS = "23456789";
const SYMBOLS = "!@#$%^&*-_=+";
const ALL = LOWER + UPPER + DIGITS + SYMBOLS;

/** Password with at least one character from every class, shuffled. */
function generatePassword(length = 20): string {
  const pick = (set: string) => set[randomInt(set.length)];
  const chars = [pick(LOWER), pick(UPPER), pick(DIGITS), pick(SYMBOLS)];
  while (chars.length < length) chars.push(pick(ALL));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

type Values = { title: string; username: string; password: string; url: string; notes: string };

const IS_WINDOWS = process.platform === "win32";

export default function Command() {
  const { push } = useNavigation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [reveal, setReveal] = useState(false);
  const [allowAgentUse, setAllowAgentUse] = useState(false);
  const [allowMacOffSync, setAllowMacOffSync] = useState(false);
  const [busy, setBusy] = useState(false);
  const [unlockChecked, setUnlockChecked] = useState(!IS_WINDOWS);
  const [unlockRequired, setUnlockRequired] = useState(false);
  const [unlockError, setUnlockError] = useState<string>();
  const [unlocking, setUnlocking] = useState(false);

  useEffect(() => {
    if (!IS_WINDOWS) return;
    let cancelled = false;
    void runEnpassOnce()
      .then(() => {
        if (!cancelled) setUnlockChecked(true);
      })
      .catch((e) => {
        if (cancelled) return;
        setUnlockError(e instanceof Error ? e.message : String(e));
        setUnlockRequired(true);
        setUnlockChecked(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function generate() {
    const generated = generatePassword();
    setPassword(generated);
    // No concealed flag: the generated password should stay in the system
    // clipboard and show up in Raycast's clipboard history.
    await Clipboard.copy(generated);
    await showHUD(`Generated ${generated.length} characters · copied to clipboard`);
  }

  async function handleSubmit(values: Values) {
    const title = values.title.trim();
    if (!title) {
      await showToast({ style: Toast.Style.Failure, title: "A title is required" });
      return;
    }
    const chosenPassword = values.password || password;
    if (!chosenPassword) {
      await showToast({ style: Toast.Style.Failure, title: "Paste a password or press ⌘G to generate one" });
      return;
    }

    try {
      if (allowAgentUse) normalizeOrigin(values.url);
    } catch (e) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Site URL needed for agent access",
        message: e instanceof Error ? e.message : String(e),
      });
      return;
    }
    setBusy(true);
    const toast = await showToast({
      style: Toast.Style.Animated,
      title: "Creating entry",
      message: "Approve Touch ID to unlock the vault",
    });
    try {
      const output = await createLoginEntry({
        title,
        username: values.username.trim(),
        password: chosenPassword,
        url: values.url.trim(),
        notes: values.notes.trim(),
      });
      let agentPolicyMessage: string | undefined;
      if (allowAgentUse) {
        try {
          const uuid = parseCreatedEntryUuid(output);
          if (!uuid) {
            throw new Error("Could not determine the new entry UUID from enpasscli output; nothing was opted in.");
          }
          const prefs = getPreferenceValues<{ agentPolicyPath?: string; agentExportDir?: string }>();
          const policyPath = agentPolicyPathForPref(prefs.agentPolicyPath);
          const legacyPolicyPath = policyPathForPref(prefs.agentExportDir);
          const current = loadAgentAccessPolicy(policyPath);
          const legacyPolicy = loadPolicy(legacyPolicyPath);
          const actorSync = allowAgentUse && allowMacOffSync;
          const { agentPolicy: next, legacyPolicy: nextLegacy } = setRemoteVaultAccess(current, legacyPolicy, {
            uuid,
            title,
            url: values.url.trim(),
            allowAgentUseOnMac: allowAgentUse,
            allowMacOffSync: actorSync,
          });
          saveAgentAccessPolicy(policyPath, next);
          savePolicy(legacyPolicyPath, nextLegacy);
          agentPolicyMessage = actorSync
            ? "agent use on Mac + Remote Vault (Mac-off sync to Lightsail) enabled"
            : "agent use on Mac enabled (Remote Vault off)";
        } catch (e) {
          // The Enpass entry already exists; never roll it back or claim both succeeded.
          toast.hide();
          await Clipboard.copy(chosenPassword);
          await showToast({
            style: Toast.Style.Failure,
            title: "Entry created, but agent access policy failed",
            message: e instanceof Error ? e.message : String(e),
          });
          await popToRoot();
          return;
        }
      }
      toast.hide();
      // Keep the final password on the clipboard after the entry is written,
      // so the paste target already has it and Raycast clipboard shows it.
      await Clipboard.copy(chosenPassword);
      if (agentPolicyMessage) {
        await showHUD(`Created “${title}” · password copied · ${agentPolicyMessage}`);
      } else {
        await showHUD(`Created “${title}” · password copied to clipboard`);
      }
      await popToRoot();
    } catch (e) {
      toast.style = Toast.Style.Failure;
      toast.title = "Could not create the entry";
      toast.message = e instanceof Error ? e.message : String(e);
    } finally {
      setBusy(false);
    }
  }

  if (IS_WINDOWS && unlockRequired) {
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
            try {
              await runEnpassOnce(true, masterPassword);
              setUnlockRequired(false);
              setUnlockError(undefined);
              await showHUD("Vault unlocked · Windows key saved");
            } catch (e) {
              setUnlockError(e instanceof Error ? e.message : String(e));
            } finally {
              setUnlocking(false);
            }
          })();
        }}
      />
    );
  }

  if (IS_WINDOWS && !unlockChecked) {
    return (
      <Form isLoading navigationTitle="Create Login Entry">
        <Form.Description text="Checking the saved Enpass vault key…" />
      </Form>
    );
  }

  return (
    <Form
      isLoading={busy}
      navigationTitle="Create Login Entry"
      actions={
        <ActionPanel>
          <Action.SubmitForm title="Create Entry" icon={Icon.Plus} onSubmit={handleSubmit} />
          <Action
            title={reveal ? "Hide Password" : "Show Password"}
            icon={Icon.Eye}
            shortcut={cmdShortcut(["shift"], "p")}
            onAction={() => setReveal((value) => !value)}
          />
          <Action
            title="Generate New Password"
            icon={Icon.ArrowClockwise}
            shortcut={cmdShortcut([], "g")}
            onAction={generate}
          />
          <Action
            title="Clipboard History (Last 6)…"
            icon={Icon.Clipboard}
            shortcut={cmdShortcut(["shift"], "h")}
            onAction={() =>
              push(
                <ClipboardHistoryPicker
                  onPickUsername={(value) => {
                    setUsername(value);
                    void showHUD("Filled username from Clipboard History");
                  }}
                  onPickPassword={(value) => {
                    setPassword(value);
                    setReveal(true);
                    void showHUD("Filled password from Clipboard History · revealed in form");
                  }}
                />,
              )
            }
          />
          <Action
            title="Open Enpass to Sync"
            icon={Icon.AppWindow}
            shortcut={cmdShortcut(["shift"], "o")}
            onAction={openEnpass}
          />
        </ActionPanel>
      }
    >
      <Form.Description text="New login entry in Enpass. Use ⌘K → Clipboard History (Last 6)… (or ⌘⇧H) to view clipboard entries, then choose Use as Username or Use as Password." />
      <Form.TextField id="title" title="Title" placeholder="Where this login is used" autoFocus />
      <Form.TextField
        id="username"
        title="Username"
        placeholder="Email or username"
        value={username}
        onChange={setUsername}
      />
      {reveal ? (
        <Form.TextField
          id="password"
          title="Password"
          value={password}
          onChange={setPassword}
          placeholder="Paste or type your password"
        />
      ) : (
        <Form.PasswordField
          id="password"
          title="Password"
          value={password}
          onChange={setPassword}
          placeholder="Paste or type your password"
        />
      )}
      <Form.Checkbox
        id="reveal"
        title="Show password"
        label="Reveal what I am typing"
        value={reveal}
        onChange={setReveal}
      />
      <Form.TextField id="url" title="URL" placeholder="https://…" />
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
      <Form.TextArea id="notes" title="Notes" placeholder="Optional" />
    </Form>
  );
}
