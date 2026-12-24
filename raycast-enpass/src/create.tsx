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
import { useState } from "react";
import { createLoginEntry, openEnpass } from "./enpass";
import { addOptIn, loadPolicy, parseCreatedEntryUuid, policyPathForPref, savePolicy } from "./agentExportCore";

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

export default function Command() {
  const [password, setPassword] = useState("");
  const [reveal, setReveal] = useState(false);
  const [addToRemoteVault, setAddToRemoteVault] = useState(false);
  const [busy, setBusy] = useState(false);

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
      let remoteOptInMessage: string | undefined;
      if (addToRemoteVault) {
        try {
          const uuid = parseCreatedEntryUuid(output);
          if (!uuid) {
            throw new Error("Could not determine the new entry UUID from enpasscli output; nothing was opted in.");
          }
          const policyPath = policyPathForPref(getPreferenceValues<{ agentExportDir?: string }>().agentExportDir);
          const current = loadPolicy(policyPath);
          const result = addOptIn(current, {
            item_uuid: uuid,
            title,
            field: "password",
          });
          savePolicy(policyPath, result.policy);
          remoteOptInMessage = `Added to Remote Vault (${result.entry.env})`;
        } catch (e) {
          // The Enpass entry already exists; never roll it back or claim both succeeded.
          toast.hide();
          await Clipboard.copy(chosenPassword);
          await showToast({
            style: Toast.Style.Failure,
            title: "Entry created, but Remote Vault opt-in failed",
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
      if (remoteOptInMessage) {
        await showHUD(`Created “${title}” · password copied · ${remoteOptInMessage}`);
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
          <Action
            title="Open Enpass to Sync"
            icon={Icon.AppWindow}
            shortcut={{ modifiers: ["cmd", "shift"], key: "o" }}
            onAction={openEnpass}
          />
        </ActionPanel>
      }
    >
      <Form.Description text="New login entry in Enpass." />
      <Form.TextField id="title" title="Title" placeholder="Where this login is used" autoFocus />
      <Form.TextField id="username" title="Username" placeholder="Email or username" />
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
      <Form.Checkbox
        id="addToRemoteVault"
        title="Add to Remote Vault"
        label="Opt this entry's password field in for Agent Export to the remote/Lightsail vault. Default off; nothing is exported until you run Agent Export and approve with Touch ID."
        value={addToRemoteVault}
        onChange={setAddToRemoteVault}
      />
      <Form.TextField id="url" title="URL" placeholder="https://…" />
      <Form.TextArea id="notes" title="Notes" placeholder="Optional" />
    </Form>
  );
}
