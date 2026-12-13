import { Action, ActionPanel, Clipboard, Form, Icon, Toast, popToRoot, showHUD, showToast } from "@raycast/api";
import { randomInt } from "crypto";
import { useState } from "react";
import { createLoginEntry } from "./enpass";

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
  const [password, setPassword] = useState(generatePassword());
  const [busy, setBusy] = useState(false);

  async function handleSubmit(values: Values) {
    const title = values.title.trim();
    if (!title) {
      await showToast({ style: Toast.Style.Failure, title: "A title is required" });
      return;
    }
    const chosenPassword = values.password || password;
    if (!chosenPassword) {
      await showToast({ style: Toast.Style.Failure, title: "A password is required" });
      return;
    }

    setBusy(true);
    const toast = await showToast({
      style: Toast.Style.Animated,
      title: "Creating entry",
      message: "Approve Touch ID to unlock the vault",
    });
    try {
      await createLoginEntry({
        title,
        username: values.username.trim(),
        password: chosenPassword,
        url: values.url.trim(),
        notes: values.notes.trim(),
      });
      await Clipboard.copy(chosenPassword, { concealed: true });
      toast.hide();
      await showHUD(`Created “${title}” · password copied`);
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
      navigationTitle="Add Login Entry"
      actions={
        <ActionPanel>
          <Action.SubmitForm title="Create Entry" icon={Icon.Plus} onSubmit={handleSubmit} />
          <Action
            title="Generate New Password"
            icon={Icon.ArrowClockwise}
            shortcut={{ modifiers: ["cmd"], key: "g" }}
            onAction={() => setPassword(generatePassword())}
          />
        </ActionPanel>
      }
    >
      <Form.Description text="Writes a login entry straight into the vault through enpasscli. Only the standard login fields are supported — add custom fields, TOTP or attachments in Enpass itself. Enpass picks the new entry up when you switch back to it; just avoid editing the same entry in both apps at the same moment. The password is copied to the clipboard once the entry is created." />
      <Form.TextField id="title" title="Title" placeholder="Where this login is used" autoFocus />
      <Form.TextField id="username" title="Username" placeholder="Email or username" />
      <Form.PasswordField
        id="password"
        title="Password"
        value={password}
        onChange={setPassword}
        placeholder="Generated automatically — ⌘G for a new one"
      />
      <Form.TextField id="url" title="URL" placeholder="https://…" />
      <Form.TextArea id="notes" title="Notes" placeholder="Optional" />
    </Form>
  );
}
