import type { Keyboard } from "@raycast/api";

type ExtraModifier = "shift" | "alt" | "opt" | "ctrl";

/** Build a Command-on-macOS / Control-on-Windows shortcut. */
export function cmdShortcut(extra: ExtraModifier[], key: Keyboard.KeyEquivalent): Keyboard.Shortcut {
  const macModifiers: Keyboard.KeyModifier[] = ["cmd", ...extra];
  const windowsExtra = extra.map((modifier) => (modifier === "opt" ? "alt" : modifier)) as Keyboard.KeyModifier[];
  const windowsModifiers: Keyboard.KeyModifier[] = ["ctrl", ...windowsExtra];
  return {
    macOS: { modifiers: macModifiers, key },
    Windows: { modifiers: windowsModifiers, key },
  };
}
