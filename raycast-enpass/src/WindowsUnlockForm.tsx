import { Action, ActionPanel, Form, Icon } from "@raycast/api";

export function WindowsUnlockForm({
  error,
  busy,
  onSubmit,
}: {
  error?: string;
  busy?: boolean;
  onSubmit: (masterPassword: string) => void;
}) {
  return (
    <Form
      isLoading={busy}
      navigationTitle="Unlock Enpass Vault"
      actions={
        <ActionPanel>
          <Action.SubmitForm
            title="Unlock Vault"
            icon={Icon.Key}
            onSubmit={(values: { masterPassword: string }) => onSubmit(values.masterPassword)}
          />
        </ActionPanel>
      }
    >
      <Form.Description text="Enter your Enpass master password once. The extension stores a Windows DPAPI-protected vault key for this Windows user, so later opens unlock without asking again." />
      <Form.PasswordField
        id="masterPassword"
        title="Enpass Master Password"
        placeholder="Master password"
        autoFocus
      />
      {error ? <Form.Description title="Unlock failed" text={error} /> : null}
    </Form>
  );
}
