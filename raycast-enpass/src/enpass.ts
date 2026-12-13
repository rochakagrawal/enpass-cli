import { getPreferenceValues } from "@raycast/api";
import { execFile, spawn } from "child_process";
import * as fs from "fs";
import * as path from "path";

export type Prefs = { binaryPath: string; vaultPath: string };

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
  fields: FieldView[];
};

export function expandHome(p: string): string {
  const value = p.trim();
  if (value === "~") return process.env.HOME ?? value;
  if (value.startsWith("~/")) return `${process.env.HOME ?? ""}${value.slice(1)}`;
  return value;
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
  const home = process.env.HOME ?? "";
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
  candidates.add(
    path.join(home, "Library/Containers/in.sinew.Enpass-Desktop.App/Data/Library/Application Support/Enpass"),
  );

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

/** Read every entry with all fields, unlocked with Touch ID only. */
export function runEnpass(filter?: string): Promise<EntryView[]> {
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

/**
 * Raycast runs development builds under React StrictMode, which fires effects
 * twice — that would spawn two CLI runs and so show two Touch ID sheets for one
 * open. Share the in-flight read so only one unlock happens per open.
 */
let inFlight: Promise<EntryView[]> | null = null;
let cached: { entries: EntryView[]; at: number } | null = null;
const CACHE_TTL_MS = 120_000;

export function runEnpassOnce(force = false): Promise<EntryView[]> {
  if (!force && cached && Date.now() - cached.at < CACHE_TTL_MS) return Promise.resolve(cached.entries);
  if (!inFlight) {
    inFlight = runEnpass()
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

/**
 * One-time setup: answer enpasscli's hidden password prompt so it caches the
 * derived vault key in the login keychain. After that, `-biometric` unlocks with
 * Touch ID alone. The password is written to the child's stdin and never to an
 * environment variable, a file, or the process list.
 */
export function seedMasterPassword(password: string): Promise<void> {
  const prefs = getPreferenceValues<Prefs>();
  const vaultPath = resolveVaultPath(prefs.vaultPath);
  // No -nonInteractive: enpasscli needs its hidden password prompt, which reads
  // stdin when there is no controlling terminal (true for Raycast children).
  const args = ["-biometric", "-vault", vaultPath, "-log", "error", "dryrun"];

  return new Promise((resolve, reject) => {
    const child = spawn(prefs.binaryPath, args, { stdio: ["pipe", "pipe", "pipe"] });
    let output = "";
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("Timed out waiting for Touch ID or the master password"));
    }, 180_000);

    child.stdout.on("data", (d: Buffer) => (output += d.toString()));
    child.stderr.on("data", (d: Buffer) => (output += d.toString()));
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      try {
        fs.writeFileSync(
          "/private/var/folders/sc/g5m9dtbx2nlg8356g5h_43840000gn/T/opencode/seed.log",
          `exit=${code}\nvault=${vaultPath}\n${output}`,
        );
      } catch {
        /* debug only */
      }
      if (code === 0) resolve();
      else reject(new Error(output.trim().split("\n").slice(-3).join(" ") || `enpasscli exited with code ${code}`));
    });

    child.stdin.write(`${password}\n`);
  });
}
