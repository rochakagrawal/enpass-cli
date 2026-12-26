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
} from "@raycast/api";
import { randomInt } from "crypto";
import { useCallback, useEffect, useState } from "react";
import { createLoginEntry, openEnpass } from "./enpass";
import { parseCreatedEntryUuid } from "./agentExportCore";
import {
  MAC_OFF_SERVER_WARNING,
  agentPolicyPathForPref,
  loadAgentAccessPolicy,
  normalizeOrigin,
  saveAgentAccessPolicy,
  setAgentAccess,
} from "./agentAccessPolicy";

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

const CLIPBOARD_HISTORY_MAX_OFFSET = 5;

function previewClipboardText(text: string): string {
  const single = text.replace(/\s+/g, " ").trim();
  if (!single) return "(empty text)";
  return single.length > 70 ? `${single.slice(0, 67)}…` : single;
}

export default function Command() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [reveal, setReveal] = useState(false);
  const [allowAgentUse, setAllowAgentUse] = useState(false);
  const [allowMacOffSync, setAllowMacOffSync] = useState(false);
  const [busy, setBusy] = useState(false);
  const [clipboardHistory, setClipboardHistory] = useState<string[]>([]);
  const [clipboardHistoryLoading, setClipboardHistoryLoading] = useState(false);

  const refreshClipboardHistory = useCallback(async () => {
    setClipboardHistoryLoading(true);
    try {
      const items: string[] = [];
      const seen = new Set<string>();
      for (let offset = 0; offset <= CLIPBOARD_HISTORY_MAX_OFFSET; offset++) {
        try {
          const text = await Clipboard.readText({ offset });
          if (text && !seen.has(text)) {
            seen.add(text);
            items.push(text);
          }
        } catch {
          break;
        }
      }
      setClipboardHistory(items);
    } finally {
      setClipboardHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshClipboardHistory();
  }, [refreshClipboardHistory]);

  function clipboardHistoryActions(setValue: (value: string) => void, fieldLabel: string) {
    if (clipboardHistory.length === 0) {
      return [
        <Action
          key="empty"
          title={clipboardHistoryLoading ? "Loading Clipboard History…" : "No recent clipboard items"}
          icon={Icon.Clipboard}
          onAction={() => void refreshClipboardHistory()}
        />,
      ];
    }
    return [
      ...clipboardHistory.map((text, index) => (
        <Action
          key={`history-${index}`}
          title={previewClipboardText(text)}
          icon={Icon.Clipboard}
          onAction={() => {
            setValue(text);
            void showHUD(`Filled ${fieldLabel} from Clipboard History`);
          }}
        />
      )),
      <Action
        key="refresh"
        title="Refresh Clipboard History"
        icon={Icon.ArrowClockwise}
        onAction={() => void refreshClipboardHistory()}
      />,
    ];
  }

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
          const policyPath = agentPolicyPathForPref(
            getPreferenceValues<{ agentPolicyPath?: string }>().agentPolicyPath,
          );
          const current = loadAgentAccessPolicy(policyPath);
          const actorSync = allowAgentUse && allowMacOffSync;
          const next = setAgentAccess(current, {
            uuid,
            title,
            url: values.url.trim(),
            allowAgentUseOnMac: allowAgentUse,
            allowMacOffSync: actorSync,
          });
          saveAgentAccessPolicy(policyPath, next);
          agentPolicyMessage = actorSync
            ? "agent use on Mac + Mac-off sync to Lightsail enabled"
            : "agent use on Mac enabled (Mac-off sync off)";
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
            shortcut={{ modifiers: ["cmd", "shift"], key: "p" }}
            onAction={() => setReveal((value) => !value)}
          />
          <Action
            title="Generate New Password"
            icon={Icon.ArrowClockwise}
            shortcut={{ modifiers: ["cmd"], key: "g" }}
            onAction={generate}
          />
          <ActionPanel.Submenu
            title="Paste Username from Clipboard History"
            icon={Icon.Clipboard}
            onOpen={() => void refreshClipboardHistory()}
          >
            {clipboardHistoryActions(setUsername, "username")}
          </ActionPanel.Submenu>
          <ActionPanel.Submenu
            title="Paste Password from Clipboard History"
            icon={Icon.Clipboard}
            onOpen={() => void refreshClipboardHistory()}
          >
            {clipboardHistoryActions(setPassword, "password")}
          </ActionPanel.Submenu>
          <Action
            title="Open Enpass to Sync"
            icon={Icon.AppWindow}
            shortcut={{ modifiers: ["cmd", "shift"], key: "o" }}
            onAction={openEnpass}
          />
        </ActionPanel>
      }
    >
      <Form.Description text="New login entry in Enpass. Use ⌘K → Paste Username/Password from Clipboard History to fill fields without leaving this form." />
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
        title="Allow agent use on Mac"
        label="Expose this login to the agent for website-login injection on this Mac using the URL's exact site origin. Default off."
        value={allowAgentUse}
        onChange={(value) => {
          setAllowAgentUse(value);
          if (!value) setAllowMacOffSync(false);
        }}
      />
      {allowAgentUse ? (
        <Form.Checkbox
          id="allowMacOffSync"
          title="Allow Mac-off sync to Lightsail"
          label={`Copy this item into encrypted Mac-off sync bundles for Lightsail when you approve export. ${MAC_OFF_SERVER_WARNING}`}
          value={allowMacOffSync}
          onChange={setAllowMacOffSync}
        />
      ) : (
        <Form.Description text="Mac-off sync to Lightsail is off. Turn on “Allow agent use on Mac” first; sync can only be enabled after that." />
      )}
      <Form.TextArea id="notes" title="Notes" placeholder="Optional" />
    </Form>
  );
}
