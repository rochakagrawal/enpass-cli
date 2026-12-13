import { Action, ActionPanel, Form, Icon, Toast, popToRoot, showToast } from "@raycast/api";
import { useState } from "react";
import { seedMasterPassword } from "./enpass";

/**
 * One-time setup. enpasscli caches the derived vault key in the login keychain
 * after the first successful unlock; answering its hidden password prompt here
 * means every later run (including "Search Enpass") needs Touch ID only.
 */
export default function Command() {
  const [busy, setBusy] = useState(false);

  async function handleSubmit(values: { password: string }) {
    if (!values.password) {
      await showToast({ style: Toast.Style.Failure, title: "Enter your Enpass master password" });
      return;
    }
    setBusy(true);
    const toast = await showToast({
      style: Toast.Style.Animated,
      title: "Unlocking Enpass",
      message: "Approve Touch ID, then wait for the key to be stored",
    });
    try {
      await seedMasterPassword(values.password);
      toast.style = Toast.Style.Success;
      toast.title = "Vault key stored in Keychain";
      toast.message = "Search Enpass now unlocks with Touch ID alone";
      await popToRoot();
    } catch (e) {
      toast.style = Toast.Style.Failure;
      toast.title = "Could not unlock the vault";
      toast.message = e instanceof Error ? e.message : String(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Form
      isLoading={busy}
      navigationTitle="Unlock Enpass with Master Password"
      actions={
        <ActionPanel>
          <Action.SubmitForm title="Unlock and Store Key" icon={Icon.LockUnlocked} onSubmit={handleSubmit} />
        </ActionPanel>
      }
    >
      <Form.Description text="One time only. The password is passed to enpasscli's hidden prompt and never stored; enpasscli saves the derived key in your login keychain so later runs use Touch ID." />
      <Form.PasswordField id="password" title="Master Password" placeholder="Enpass master password" storeValue={false} />
    </Form>
  );
}
