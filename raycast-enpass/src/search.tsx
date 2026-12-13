import {
  Action,
  ActionPanel,
  Clipboard,
  Icon,
  List,
  getPreferenceValues,
  showToast,
  Toast,
} from "@raycast/api";
import { execFile } from "child_process";
import { createHmac } from "crypto";
import * as fs from "fs";
import * as path from "path";
import { useCallback, useEffect, useMemo, useState } from "react";

type Prefs = { binaryPath: string; vaultPath: string };

/**
 * Shape of `enpasscli -json -detailed show` (enpass-cli @ c288645):
 *
 * [
 *   {
 *     "uuid": "489e13cc-...",
 *     "title": "Whatever",
 *     "subtitle": "johndoe@whatever.com",
 *     "category": "login",
 *     "fields": [
 *       { "type": "username", "value": "johndoe@whatever.com" },
 *       { "type": "password", "sensitive": true, "value": "..." },
 *       { "type": "section", "label": "INCOMING" },
 *       { "type": "text", "label": "URL", "value": "https://..." },
 *       { "type": "totp", "label": "TOTP", "sensitive": true, "value": "<base32 secret>", "totp_code": "123456" }
 *     ]
 *   }
 * ]
 *
 * The original handoff version expected a flat object per entry
 * ({ title, fieldName: value }); the real output nests every field in `fields`
 * and marks secrets with `sensitive`.
 */
type FieldView = {
  type: string;
  label?: string;
  sensitive?: boolean;
  value?: string;
  totp_code?: string;
  totp_error?: string;
};

type EntryView = {
  uuid: string;
  title: string;
  subtitle?: string;
  category?: string;
  fields: FieldView[];
};

type Row = {
  key: string;
  entry: EntryView;
  field: FieldView;
  label: string;
  section?: string;
};

const TYPE_LABELS: Record<string, string> = {
  username: "Username",
  password: "Password",
  email: "Email",
  url: "URL",
  totp: "TOTP",
  note: "Notes",
  phone: "Phone",
  text: "Field",
};

function expandHome(p: string): string {
  const path = p.trim();
  if (path === "~") return process.env.HOME ?? path;
  if (path.startsWith("~/")) return `${process.env.HOME ?? ""}${path.slice(1)}`;
  return path;
}

/**
 * Accepts a vault folder, the `vaults` parent folder, or a direct
 * vault.enpassdb path, and returns the folder the CLI needs. If several
 * vaults live in the folder, the most recently modified one wins.
 */
function resolveVaultPath(prefPath: string): string {
  const p = expandHome(prefPath);
  if (!p) return p;
  try {
    if (fs.statSync(p).isFile() && path.basename(p) === "vault.enpassdb") return path.dirname(p);
  } catch {
    /* missing or unreadable: the CLI will report it */
  }
  if (fs.existsSync(path.join(p, "vault.enpassdb"))) return p;
  try {
    const found = fs
      .readdirSync(p, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => path.join(p, d.name, "vault.enpassdb"))
      .filter((f) => fs.existsSync(f));
    if (found.length > 0) {
      found.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
      return path.dirname(found[0]);
    }
  } catch {
    /* permission denied or missing: fall through to the CLI error */
  }
  return p;
}

function fieldLabel(field: FieldView): string {
  if (field.label && field.label.trim() !== "") return field.label.trim();
  return TYPE_LABELS[field.type] ?? field.type;
}

function runEnpass(filter?: string): Promise<EntryView[]> {
  const prefs = getPreferenceValues<Prefs>();
  const vaultPath = resolveVaultPath(prefs.vaultPath);
  const args = ["-json", "-detailed", "-biometric", "-nonInteractive", `-vault=${vaultPath}`];
  if (filter) args.push("-exact");
  args.push("show");
  if (filter) args.push(filter);

  return new Promise((resolve, reject) => {
    execFile(prefs.binaryPath, args, { timeout: 120_000, maxBuffer: 64 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        const detail = String(stderr || "").trim() || err.message;
        return reject(new Error(`${detail} (vault: ${vaultPath})`));
      }
      try {
        const raw = JSON.parse(stdout);
        resolve(Array.isArray(raw) ? (raw as EntryView[]) : []);
      } catch (e) {
        reject(new Error(`Unexpected enpasscli output: ${String(e)}`));
      }
    });
  });
}

/** Decode a base32 TOTP secret (RFC 4648, padding and spaces tolerated). */
function base32Decode(secret: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = secret.replace(/[\s-]+/g, "").replace(/=+$/, "").toUpperCase();
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/** Compute the current RFC 6238 code, accepting a raw secret or an otpauth:// URL. */
function totpCode(secret: string, now = Date.now()): string | null {
  let raw = secret.trim();
  let period = 30;
  let digits = 6;
  let algorithm = "sha1";

  if (raw.toLowerCase().startsWith("otpauth://")) {
    const params = new URLSearchParams(raw.split("?")[1] ?? "");
    raw = params.get("secret") ?? "";
    period = Number(params.get("period") ?? 30) || 30;
    digits = Number(params.get("digits") ?? 6) || 6;
    algorithm = (params.get("algorithm") ?? "sha1").toLowerCase();
  }
  if (!raw) return null;

  const counter = Math.floor(now / 1000 / period);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac(algorithm, base32Decode(raw)).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3]) %
    10 ** digits;
  return code.toString().padStart(digits, "0");
}

function previewValue(value: string, hidden: boolean): string | undefined {
  if (value === undefined || value === "") return undefined;
  if (hidden) return "••••••••";
  const single = value.replace(/\s+/g, " ").trim();
  return single.length > 80 ? `${single.slice(0, 77)}…` : single;
}

export default function Command() {
  const [entries, setEntries] = useState<EntryView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>();
  const [, setTick] = useState(0);

  const load = useCallback(async () => {
    setLoading(true);
    setError(undefined);
    try {
      setEntries(await runEnpass());
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      setError(message);
      await showToast({ style: Toast.Style.Failure, title: "Enpass unlock/search failed", message });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Re-render on 30-second TOTP boundaries so codes roll over without
  // re-running the CLI, but don't repaint thousands of rows every second.
  useEffect(() => {
    if (!entries.some((entry) => entry.fields.some((field) => field.type === "totp" && field.value))) return;
    const t = setInterval(() => {
      if (Math.floor(Date.now() / 1000) % 30 === 0) setTick((n) => n + 1);
    }, 1000);
    return () => clearInterval(t);
  }, [entries]);

  const rows = useMemo<Row[]>(() => {
    const out: Row[] = [];
    for (const entry of entries) {
      let section: string | undefined;
      entry.fields.forEach((field, index) => {
        if (field.type === "section") {
          section = fieldLabel(field);
          return;
        }
        const label = fieldLabel(field);
        out.push({ key: `${entry.uuid}-${index}`, entry, field, label, section });
      });
    }
    return out;
  }, [entries]);

  // Group rows back per entry so each entry is one List.Section.
  const sections = useMemo(() => {
    const map = new Map<string, { entry: EntryView; rows: Row[] }>();
    for (const row of rows) {
      const key = row.entry.uuid;
      if (!map.has(key)) map.set(key, { entry: row.entry, rows: [] });
      map.get(key)!.rows.push(row);
    }
    return Array.from(map.values());
  }, [rows]);

  return (
    <List
      isLoading={loading}
      searchBarPlaceholder="Search Enpass entries and fields…"
      actions={
        <ActionPanel>
          <Action title="Reload Vault" icon={Icon.ArrowClockwise} onAction={load} shortcut={{ modifiers: ["cmd"], key: "r" }} />
        </ActionPanel>
      }
    >
      {error && !loading ? (
        <List.EmptyView
          icon={Icon.ExclamationMark}
          title="Could not read the Enpass vault"
          description={`${error}\n\nCheck the vault path and binary in the extension preferences, and give Raycast Full Disk Access if the vault lives in Enpass's container.`}
          actions={
            <ActionPanel>
              <Action title="Reload Vault" icon={Icon.ArrowClockwise} onAction={load} />
            </ActionPanel>
          }
        />
      ) : (
        sections.map(({ entry, rows }) => (
          <List.Section key={entry.uuid} title={entry.title} subtitle={entry.subtitle ?? entry.category}>
            {rows.map(({ key, field, label, section }) => (
              <List.Item
                key={key}
                title={label}
                subtitle={
                  section
                    ? `${section} · ${previewValue(field.value ?? "", !!field.sensitive) ?? ""}`
                    : previewValue(field.value ?? "", !!field.sensitive)
                }
                keywords={[entry.title, entry.subtitle ?? "", entry.category ?? "", label, section ?? ""].filter(
                  Boolean,
                )}
                icon={iconFor(field)}
                accessories={accessoriesFor(field)}
                actions={<FieldActions entry={entry} field={field} label={label} onReload={load} />}
              />
            ))}
          </List.Section>
        ))
      )}
    </List>
  );
}

function iconFor(field: FieldView) {
  switch (field.type) {
    case "password":
      return Icon.Key;
    case "username":
    case "email":
      return Icon.Person;
    case "url":
      return Icon.Globe;
    case "totp":
      return Icon.Clock;
    case "note":
      return Icon.Text;
    default:
      return Icon.Tag;
  }
}

function accessoriesFor(field: FieldView): List.Item.Accessory[] {
  if (field.type === "totp" && field.value) {
    const code = totpCode(field.value);
    if (code) return [{ text: code, icon: Icon.Clock }];
  }
  return [];
}

function FieldActions({
  entry,
  field,
  label,
  onReload,
}: {
  entry: EntryView;
  field: FieldView;
  label: string;
  onReload: () => void;
}) {
  const secret = field.sensitive ?? false;
  const currentValue =
    field.type === "totp" && field.value ? (totpCode(field.value) ?? field.totp_code ?? "") : (field.value ?? "");

  const copy = async (value: string, what: string) => {
    await Clipboard.copy(value, { concealed: secret });
    await showToast({ title: `Copied ${what}`, message: entry.title });
  };

  return (
    <ActionPanel title={`${entry.title} — ${label}`}>
      <Action
        title={field.type === "totp" ? "Copy Current Code" : `Copy ${label}`}
        icon={Icon.Clipboard}
        onAction={() => copy(currentValue, field.type === "totp" ? "TOTP code" : label)}
      />
      <Action.Paste
        title={field.type === "totp" ? "Paste Current Code" : `Paste ${label}`}
        content={currentValue}
        onPaste={async () => showToast({ title: `Pasted ${label}`, message: entry.title })}
      />
      {entry.subtitle ? (
        <Action.CopyToClipboard title="Copy Entry Username" content={entry.subtitle} />
      ) : null}
      <Action.CopyToClipboard title="Copy Entry Title" content={entry.title} />
      <Action
        title="Reload Vault"
        icon={Icon.ArrowClockwise}
        shortcut={{ modifiers: ["cmd"], key: "r" }}
        onAction={onReload}
      />
    </ActionPanel>
  );
}
