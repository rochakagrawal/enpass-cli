import * as path from "path";
import { expandHome, writePrivateFileAtomic } from "./agentExportCore";

export const SNIPPET_IMPORT_MARKER = "Imported from Raycast snippet";
export const DEFAULT_SNIPPET_EXPORT_DIR = "~/Desktop/Enpass Snippets";

/**
 * Titles that mark a password-only entry as a snippet-style API key. Entries
 * carrying the legacy Raycast-import note are always included, so older
 * snippets with unrelated titles keep coming along.
 */
export const SNIPPET_TITLE_PATTERN =
  /\b(?:api|keys?|tokens?|secrets?|client\s*id|pat|webhooks?|bearer|mcp|licen[cs]e|credentials?|auth)\b/i;

export type SnippetSourceField = {
  type: string;
  label?: string;
  sensitive?: boolean;
  value?: string;
};

export type SnippetSourceEntry = {
  uuid?: string;
  title: string;
  note?: string;
  fields: SnippetSourceField[];
};

export type SnippetExportItem = {
  name: string;
  text: string;
  keyword?: string;
};

export type SnippetExportResult = {
  path: string;
  count: number;
};

function noteOf(entry: SnippetSourceEntry): string {
  return (entry.note ?? "").trim();
}

/**
 * A snippet item is only ever a title plus a single password/key: any URL,
 * username, email, custom field or TOTP excludes it, so website logins can
 * never leak into the keyboard snippets file.
 */
export function isPasswordOnlyEntry(entry: SnippetSourceEntry): boolean {
  const nonSections = (entry.fields ?? []).filter((field) => field.type !== "section");
  if (nonSections.length !== 1) return false;
  const field = nonSections[0];
  return field.type === "password" && (field.value ?? "").trim() !== "";
}

export function isSnippetLikeEntry(entry: SnippetSourceEntry): boolean {
  if (noteOf(entry).includes(SNIPPET_IMPORT_MARKER)) return true;
  return SNIPPET_TITLE_PATTERN.test((entry.title ?? "").trim());
}

export function toSnippetExportItem(entry: SnippetSourceEntry): SnippetExportItem | null {
  if (!isPasswordOnlyEntry(entry) || !isSnippetLikeEntry(entry)) return null;
  const passwordField = entry.fields.find((field) => field.type === "password");
  const text = (passwordField?.value ?? "").trim();
  const name = (entry.title ?? "").trim();
  if (!text || !name) return null;
  const item: SnippetExportItem = { name, text };
  const keyword = noteOf(entry).match(/\(keyword:\s*([^)]+)\)/);
  if (keyword && keyword[1].trim()) item.keyword = keyword[1].trim();
  return item;
}

export function collectSnippetExportItems(entries: SnippetSourceEntry[]): SnippetExportItem[] {
  const items: SnippetExportItem[] = [];
  for (const entry of entries) {
    const item = toSnippetExportItem(entry);
    if (item) items.push(item);
  }
  items.sort((a, b) => a.name.localeCompare(b.name));
  return items;
}

function timestampForFile(date: Date): string {
  const pad = (value: number) => String(value).padStart(2, "0");
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ` +
    `${pad(date.getHours())}.${pad(date.getMinutes())}.${pad(date.getSeconds())}`
  );
}

export function snippetExportDirForPref(pref?: string): string {
  return expandHome((pref ?? "").trim() || DEFAULT_SNIPPET_EXPORT_DIR);
}

/**
 * Write a Raycast-compatible snippets JSON file (an array of name/text items,
 * with an optional keyword). The file is created atomically with mode 0600.
 */
export function writeSnippetExport(
  dirPreference: string | undefined,
  items: SnippetExportItem[],
  now: Date = new Date(),
): SnippetExportResult {
  if (items.length === 0) throw new Error("No snippet items to export");
  const clean = items.map((item) => {
    const name = item.name.trim();
    const text = item.text.trim();
    if (!name || !text) throw new Error("Snippet items need both a name and a value");
    const out: SnippetExportItem = { name, text };
    if (item.keyword && item.keyword.trim()) out.keyword = item.keyword.trim();
    return out;
  });
  const dir = snippetExportDirForPref(dirPreference);
  const filePath = path.join(dir, `Snippets ${timestampForFile(now)}.json`);
  writePrivateFileAtomic(filePath, JSON.stringify(clean, null, 2) + "\n");
  return { path: filePath, count: clean.length };
}
