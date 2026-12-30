import { closeMainWindow, getPreferenceValues, open } from "@raycast/api";
import { execFile, type ExecFileOptions } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

export type Prefs = { binaryPath: string; vaultPath: string };

const IS_WINDOWS = process.platform === "win32";
const ENPASS_APP = "/Applications/Enpass.app";

function windowsAppCandidates(): string[] {
  const roots = [process.env.LOCALAPPDATA, process.env.ProgramFiles, process.env["ProgramFiles(x86)"], process.env.APPDATA];
  const candidates: string[] = [];
  for (const root of roots) {
    if (!root) continue;
    candidates.push(path.join(root, "Programs", "Enpass", "Enpass.exe"));
    candidates.push(path.join(root, "Enpass", "Enpass.exe"));
  }
  return candidates;
}

/**
 * Entries are written straight into the vault file; carrying them to other
 * devices is the Enpass app's job, and it only syncs while it runs. This opens
 * Enpass (and steps Raycast out of the way) so the sync is one keystroke.
 */
export async function openEnpass(): Promise<void> {
  await closeMainWindow({ clearRootSearch: false });
  if (IS_WINDOWS) {
    const app = windowsAppCandidates().find((candidate) => fs.existsSync(candidate));
    if (app) {
      await open(app);
      return;
    }
    await open("enpass://");
    return;
  }
  try {
    await open(ENPASS_APP);
  } catch {
    await open("enpass://");
  }
}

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
 * The original handoff draft expected a flat object per entry
 * ({ title, fieldName: value }); the real output nests every field in `fields`
 * and marks secrets with `sensitive`.
 */
export type FieldView = {
  type: string;
  label?: string;
  sensitive?: boolean;
  value?: string;
  totp_code?: string;
  totp_error?: string;
};

export type EntryView = {
  uuid: string;
  title: string;
  subtitle?: string;
  category?: string;
  note?: string;
  fields: FieldView[];
};

export function expandHome(p: string): string {
  let value = p.trim();
  if (IS_WINDOWS) {
    value = value.replace(/%([^%]+)%/g, (match, name: string) => process.env[name] ?? match);
    if (value === "~") return os.homedir();
    if (value.startsWith("~/") || value.startsWith("~\\")) return path.join(os.homedir(), value.slice(2));
    return value;
  }
  const home = os.homedir();
  if (value === "~") return home;
  if (value.startsWith("~/")) return `${home}${value.slice(1)}`;
  return value;
}

export function expandedBinaryPath(prefPath: string): string {
  const expanded = expandHome(prefPath);
  if (IS_WINDOWS && expanded.endsWith(".exe") === false && !path.extname(expanded)) return `${expanded}.exe`;
  return expanded;
}

/** Directories that never hold a live vault; keeps the search off backups and caches. */
const SKIP_DIRS = new Set(["Backups", "Crashes", "fav", "icons", "temp", "_MACOSX"]);

function findVaultDirs(root: string, depth: number): string[] {
  if (depth < 0) return [];
  const found: string[] = [];
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    return found; // missing, or macOS blocks the folder
  }
  if (entries.some((entry) => entry.isFile() && entry.name === "vault.enpassdb")) found.push(root);
  for (const entry of entries) {
    if (!entry.isDirectory() || SKIP_DIRS.has(entry.name) || entry.name.startsWith(".")) continue;
    found.push(...findVaultDirs(path.join(root, entry.name), depth - 1));
  }
  return found;
}

/**
 * Accepts a vault folder, its `Vaults` parent, a direct vault.enpassdb path, or
 * Enpass's container folder and returns the folder the CLI needs. Enpass 6 keeps
 * the live vault at
 *   .../Application Support/Enpass/Enpass/Vaults/primary/vault.enpassdb
 * so the saved preference is a starting point, not gospel. If several vaults
 * are found, the most recently modified one wins.
 */
export function resolveVaultPath(prefPath: string): string {
  const p = expandHome(prefPath);
  const home = os.homedir();
  const candidates = new Set<string>();

  if (p) {
    candidates.add(p);
    let dir = p;
    try {
      if (fs.statSync(dir).isFile()) dir = path.dirname(dir);
    } catch {
      /* keep as is */
    }
    // Walk up a little so a stale preference (for example .../Enpass/vaults/primary)
    // still resolves, without ever scanning all of ~/Library.
    for (let i = 0; i < 2 && dir !== path.dirname(dir); i++) {
      dir = path.dirname(dir);
      if (dir === home || dir === path.join(home, "Library")) break;
      candidates.add(dir);
    }
  }
  if (IS_WINDOWS) {
    candidates.add(path.join(home, "Documents", "Enpass"));
    candidates.add(path.join(home, "Documents", "Enpass", "Vaults"));
    if (process.env.APPDATA) {
      candidates.add(path.join(process.env.APPDATA, "Sinew Software Systems Pvt Ltd", "Enpass"));
      candidates.add(path.join(process.env.APPDATA, "Sinew Software Systems Pvt Ltd", "Enpass", "Enpass"));
    }
    if (process.env.LOCALAPPDATA) {
      candidates.add(
        path.join(
          process.env.LOCALAPPDATA,
          "Packages",
          "SinewSoftwareSystems.EnpassPasswordManager_fwdy0m65qb6h2",
          "LocalState",
          "Vaults",
        ),
      );
    }
  } else {
    candidates.add(
      path.join(home, "Library/Containers/in.sinew.Enpass-Desktop.App/Data/Library/Application Support/Enpass"),
    );
  }

  const vaults: string[] = [];
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, "vault.enpassdb"))) return candidate;
    vaults.push(...findVaultDirs(candidate, 4));
  }

  const unique = Array.from(new Set(vaults));
  if (unique.length === 0) return p; // let enpasscli report the exact problem
  unique.sort((a, b) => {
    try {
      return (
        fs.statSync(path.join(b, "vault.enpassdb")).mtimeMs - fs.statSync(path.join(a, "vault.enpassdb")).mtimeMs
      );
    } catch {
      return 0;
    }
  });
  return unique[0];
}

/** Read every entry with all fields. macOS uses Keychain/Touch ID; Windows uses DPAPI. */
export function runEnpass(filter?: string, masterPassword?: string): Promise<EntryView[]> {
  const prefs = getPreferenceValues<Prefs>();
  const vaultPath = resolveVaultPath(prefs.vaultPath);
  const args = ["-json", "-detailed", "-biometric", "-remember", "-nonInteractive", `-vault=${vaultPath}`];
  if (filter) args.push("-exact");
  args.push("show");
  if (filter) args.push(filter);

  const options: ExecFileOptions = { timeout: 120_000, maxBuffer: 64 * 1024 * 1024, encoding: "utf8" };
  if (masterPassword) options.env = { ...process.env, MASTERPW: masterPassword };

  return new Promise((resolve, reject) => {
    execFile(expandedBinaryPath(prefs.binaryPath), args, options, (err, stdout, stderr) => {
      if (err) {
        const detail = String(stderr || "").trim() || err.message;
        return reject(new Error(`${detail} (vault: ${vaultPath})`));
      }
      try {
        const raw = JSON.parse(String(stdout));
        resolve(Array.isArray(raw) ? (raw as EntryView[]) : []);
      } catch (e) {
        reject(new Error(`Unexpected enpasscli output: ${String(e)}`));
      }
    });
  });
}

/**
 * Raycast runs development builds under React StrictMode, which fires effects
 * twice — that would spawn two CLI runs and so show two Touch ID sheets for one
 * open. Share the in-flight read so only one unlock happens per open.
 */
let inFlight: Promise<EntryView[]> | null = null;
let cached: { entries: EntryView[]; at: number } | null = null;
const CACHE_TTL_MS = 120_000;

export function runEnpassOnce(force = false, masterPassword?: string): Promise<EntryView[]> {
  if (!force && !masterPassword && cached && Date.now() - cached.at < CACHE_TTL_MS) return Promise.resolve(cached.entries);
  if (!inFlight) {
    inFlight = runEnpass(undefined, masterPassword)
      .then((entries) => {
        cached = { entries, at: Date.now() };
        return entries;
      })
      .finally(() => {
        inFlight = null;
      });
  }
  return inFlight;
}

/** Remove the saved OS credential-store key (macOS Keychain or Windows DPAPI). */
export function forgetSavedVaultKey(): Promise<string> {
  const prefs = getPreferenceValues<Prefs>();
  const vaultPath = resolveVaultPath(prefs.vaultPath);
  const args = ["-nonInteractive", "-log", "error", `-vault=${vaultPath}`, "forget"];
  return new Promise((resolve, reject) => {
    execFile(expandedBinaryPath(prefs.binaryPath), args, { timeout: 30_000 }, (err, stdout, stderr) => {
      const output = `${stdout ?? ""}${stderr ?? ""}`.trim();
      if (err) return reject(new Error(output || err.message));
      cached = null;
      resolve(output);
    });
  });
}

export type MetadataField = {
  type: string;
  label?: string;
  sensitive?: boolean;
};

export type MetadataEntry = {
  uuid: string;
  title: string;
  category?: string;
  fields: MetadataField[];
};

/**
 * Read only item/field metadata for the opt-in export UI. Uses `list` mode and
 * explicitly strips any value-like fields, so no secret values enter UI state,
 * logs, or rendered rows. No values are displayed.
 */
export function runEnpassMetadata(filter?: string): Promise<MetadataEntry[]> {
  const prefs = getPreferenceValues<Prefs>();
  const vaultPath = resolveVaultPath(prefs.vaultPath);
  const args = ["-json", "-detailed", "-biometric", "-remember", "-nonInteractive", `-vault=${vaultPath}`];
  if (filter) args.push("-exact");
  args.push("list");
  if (filter) args.push(filter);

  return new Promise((resolve, reject) => {
    execFile(expandedBinaryPath(prefs.binaryPath), args, { timeout: 120_000, maxBuffer: 64 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        const detail = String(stderr || "").trim() || err.message;
        return reject(new Error(`${detail} (vault: ${vaultPath})`));
      }
      try {
        const raw = JSON.parse(stdout) as Array<{
          uuid?: string;
          title?: string;
          category?: string;
          fields?: Array<{ type?: string; label?: string; sensitive?: boolean }>;
        }>;
        const entries: MetadataEntry[] = (Array.isArray(raw) ? raw : []).map((entry) => ({
          uuid: String(entry.uuid ?? ""),
          title: String(entry.title ?? ""),
          category: entry.category ? String(entry.category) : undefined,
          fields: (entry.fields ?? [])
            .filter((field) => field && typeof field.type === "string" && field.type !== "section")
            .map((field) => ({
              type: String(field.type),
              label: field.label ? String(field.label) : undefined,
              sensitive: Boolean(field.sensitive),
            })),
        }));
        resolve(entries);
      } catch (e) {
        reject(new Error(`Unexpected enpasscli metadata output: ${String(e)}`));
      }
    });
  });
}

export type LoginUpdate = {
  uuid: string;
  title: string;
  username: string;
  /** Empty leaves the stored password untouched. */
  password?: string;
  url: string;
  notes?: string;
  clearNotes?: boolean;
};

/**
 * Update an existing login by UUID. Empty fields are skipped by enpasscli, so
 * clearing a value is not possible through this path; changing one is.
 */
export function editLoginEntry(entry: LoginUpdate): Promise<string> {
  const prefs = getPreferenceValues<Prefs>();
  const vaultPath = resolveVaultPath(prefs.vaultPath);
  const args = [
    "-biometric",
    "-remember",
    "-nonInteractive",
    "-force",
    "-log",
    "error",
    `-vault=${vaultPath}`,
    `-uuid=${entry.uuid}`,
  ];
  if (entry.title) args.push("-title", entry.title);
  if (entry.username) args.push("-login", entry.username);
  if (entry.password) args.push("-password", entry.password);
  if (entry.url) args.push("-url", entry.url);
  if (entry.clearNotes) args.push("-clearNotes");
  else if (entry.notes) args.push("-notes", entry.notes);
  args.push("edit");

  return new Promise((resolve, reject) => {
    execFile(expandedBinaryPath(prefs.binaryPath), args, { timeout: 120_000 }, (err, stdout, stderr) => {
      const output = `${stdout ?? ""}${stderr ?? ""}`.trim();
      if (err) return reject(new Error(output || err.message));
      cached = null;
      resolve(output);
    });
  });
}

export type NewLoginEntry = {
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
};

/**
 * Create a login entry through enpasscli (the only category its writer
 * supports). The standard fields are exactly what the login template holds:
 * title, username, password, URL and notes — custom fields and TOTP seeds
 * have to be added in Enpass itself.
 */
export function createLoginEntry(entry: NewLoginEntry): Promise<string> {
  const prefs = getPreferenceValues<Prefs>();
  const vaultPath = resolveVaultPath(prefs.vaultPath);
  const args = [
    "-biometric",
    "-remember",
    "-nonInteractive",
    "-log",
    "error",
    `-vault=${vaultPath}`,
    "-title",
    entry.title,
    "-password",
    entry.password,
  ];
  if (entry.username) args.push("-login", entry.username);
  if (entry.url) args.push("-url", entry.url);
  if (entry.notes) args.push("-notes", entry.notes);
  args.push("create");

  return new Promise((resolve, reject) => {
    execFile(expandedBinaryPath(prefs.binaryPath), args, { timeout: 120_000 }, (err, stdout, stderr) => {
      const output = `${stdout ?? ""}${stderr ?? ""}`.trim();
      if (err) return reject(new Error(output || err.message));
      // Nothing is cached from a write, so the next Search reads the new entry.
      cached = null;
      resolve(output);
    });
  });
}
