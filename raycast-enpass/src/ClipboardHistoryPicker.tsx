import { Action, ActionPanel, Clipboard, Icon, List, useNavigation } from "@raycast/api";
import { useCallback, useEffect, useState } from "react";
import { cmdShortcut } from "./shortcuts";

const CLIPBOARD_HISTORY_MAX_OFFSET = 5;

export function previewClipboardText(text: string): string {
  const single = text.replace(/\s+/g, " ").trim();
  if (!single) return "(empty text)";
  return single.length > 70 ? `${single.slice(0, 67)}…` : single;
}

type HistoryItem = {
  offset: number;
  text: string;
};

async function readClipboardHistory(): Promise<HistoryItem[]> {
  const items: HistoryItem[] = [];
  const seen = new Set<string>();
  for (let offset = 0; offset <= CLIPBOARD_HISTORY_MAX_OFFSET; offset++) {
    try {
      const text = await Clipboard.readText({ offset });
      if (text && !seen.has(text)) {
        seen.add(text);
        items.push({ offset, text });
      }
    } catch {
      break;
    }
  }
  return items;
}

export function ClipboardHistoryPicker({
  onPickUsername,
  onPickPassword,
}: {
  onPickUsername: (value: string) => void;
  onPickPassword: (value: string) => void;
}) {
  const { pop } = useNavigation();
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setItems(await readClipboardHistory());
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <List
      isLoading={loading}
      isShowingDetail
      navigationTitle="Clipboard History (Last 6)"
      actions={
        <ActionPanel>
          <Action title="Refresh Clipboard History" icon={Icon.ArrowClockwise} onAction={() => void load()} />
        </ActionPanel>
      }
    >
      {items.length === 0 ? (
        <List.EmptyView
          icon={Icon.Clipboard}
          title="No clipboard history"
          description="Copy something in Raycast, then refresh this list."
        />
      ) : (
        items.map((item, index) => (
          <List.Item
            key={`${item.offset}-${index}`}
            title={`Clipboard entry ${item.offset + 1}`}
            subtitle={previewClipboardText(item.text)}
            icon={Icon.Clipboard}
            detail={
              <List.Item.Detail
                markdown={`### Clipboard entry ${item.offset + 1}\n\n\`\`\`\n${item.text}\n\`\`\``}
              />
            }
            actions={
              <ActionPanel title={`Clipboard entry ${item.offset + 1}`}>
                <Action
                  title="Use as Username"
                  icon={Icon.Person}
                  onAction={() => {
                    onPickUsername(item.text);
                    pop();
                  }}
                />
                <Action
                  title="Use as Password (Reveal in Form)"
                  icon={Icon.Key}
                  onAction={() => {
                    onPickPassword(item.text);
                    pop();
                  }}
                />
                <Action.CopyToClipboard title="Copy Entry Text" content={item.text} concealed={false} />
                <Action
                  title="Refresh Clipboard History"
                  icon={Icon.ArrowClockwise}
                  shortcut={cmdShortcut([], "r")}
                  onAction={() => void load()}
                />
              </ActionPanel>
            }
          />
        ))
      )}
    </List>
  );
}
