import { Action, ActionPanel, Form, Icon, Toast, showHUD, showToast, useNavigation } from "@raycast/api";
import { useState } from "react";
import { editLoginEntry, type EntryView } from "./enpass";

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
    const changed =
      title !== initial.title ||
      username !== initial.username ||
      url !== initial.url ||
      passwordChanged ||
      notesChanged;
    if (!changed) {
      await showHUD("No changes");
      pop();
      return;
    }

    setBusy(true);
    const toast = await showToast({ style: Toast.Style.Animated, title: "Updating entry" });
    try {
      await editLoginEntry({
        uuid: entry.uuid,
        title,
        username,
        password: passwordChanged ? password : "",
        url,
        notes: notesChanged ? notes : "",
        clearNotes: notesChanged && !notes,
      });
      toast.hide();
      await showHUD(`Updated “${title}”`);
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
            shortcut={{ modifiers: ["cmd", "shift"], key: "p" }}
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
      <Form.TextArea id="notes" title="Notes" defaultValue={initial.notes} placeholder="Optional notes" />
    </Form>
  );
}
