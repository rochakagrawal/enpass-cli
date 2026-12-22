import {
  Action,
  ActionPanel,
  Detail,
  Form,
  Icon,
  Toast,
  popToRoot,
  showHUD,
  showToast,
  type LaunchProps,
} from "@raycast/api";
import { useState } from "react";
import { editLoginEntry } from "./enpass";

type EditContext = {
  uuid?: string;
  title?: string;
  username?: string;
  password?: string;
  url?: string;
};

type Values = { title: string; username: string; url: string; notes: string };

export default function Command(props: LaunchProps<{ launchContext?: EditContext }>) {
  const context = props.launchContext || {};
  const initial = {
    uuid: context.uuid || "",
    title: context.title || "",
    username: context.username || "",
    password: context.password || "",
    url: context.url || "",
  };
  const [password, setPassword] = useState(initial.password);
  const [reveal, setReveal] = useState(false);
  const [busy, setBusy] = useState(false);

  if (!initial.uuid) {
    return (
      <Detail markdown={"Open **Search Enpass** and choose **Edit Entry** from the action panel (⌘E)."} />
    );
  }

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
    const changed =
      title !== initial.title ||
      username !== initial.username ||
      url !== initial.url ||
      passwordChanged ||
      notes !== "";
    if (!changed) {
      await showHUD("No changes");
      await popToRoot();
      return;
    }

    setBusy(true);
    const toast = await showToast({ style: Toast.Style.Animated, title: "Updating entry" });
    try {
      await editLoginEntry({
        uuid: initial.uuid,
        title,
        username,
        password: passwordChanged ? password : "",
        url,
        notes,
      });
      toast.hide();
      await showHUD(`Updated “${title}”`);
      await popToRoot();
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
      navigationTitle={`Edit ${initial.title || "login"}`}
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
      <Form.TextArea id="notes" title="Notes" placeholder="Leave blank to keep existing notes" />
    </Form>
  );
}
