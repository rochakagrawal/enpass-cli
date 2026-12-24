#!/usr/bin/env python3
"""One-time reconciliation between the Enpass vault and Apple Passwords.

Reads the vault through enpasscli (-remember, silent) and Apple's exported CSV
(File > Export All Passwords to File...). Writes a report plus two import sets
into a 0700 state directory. Passwords never appear in the terminal output.

Usage:
  passwords-sync.py [--apple-csv PATH] [--vault PATH] [--out DIR] [--apply-enpass]
"""
import argparse
import csv
import json
import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from urllib.parse import quote, urlparse

HOME = os.path.expanduser("~")
ENPASSCLI = "/opt/homebrew/bin/enpasscli"
DEFAULT_VAULT = (
    HOME
    + "/Library/Containers/in.sinew.Enpass-Desktop.App/Data/Library/"
    "Application Support/Enpass/Enpass/Vaults/primary"
)
STATE = os.path.join(HOME, ".local/state/enpass-apple-sync")
SEARCH_DIRS = [os.path.join(HOME, d) for d in ("Downloads", "Documents", "Desktop")]
APPLE_HEADER = ["Title", "URL", "Username", "Password", "Notes", "OTPAuth"]


def find_apple_csv():
    candidates = []
    for directory in SEARCH_DIRS:
        try:
            for name in os.listdir(directory):
                path = os.path.join(directory, name)
                if not os.path.isfile(path) or not name.lower().endswith(".csv"):
                    continue
                st = os.stat(path)
                if time.time() - st.st_mtime > 3 * 24 * 3600:
                    continue
                try:
                    with open(path, encoding="utf-8-sig", newline="") as fh:
                        header = next(csv.reader(fh), [])
                except (UnicodeDecodeError, OSError):
                    continue
                if [h.strip() for h in header[:6]] == APPLE_HEADER:
                    candidates.append((st.st_mtime, path))
        except OSError:
            continue
    candidates.sort(reverse=True)
    return candidates[0][1] if candidates else ""


def host(url):
    value = (url or "").strip()
    if not value:
        return ""
    if "://" not in value:
        value = "https://" + value
    try:
        h = (urlparse(value).hostname or "").lower()
    except ValueError:
        h = ""
    return h[4:] if h.startswith("www.") else h


def load_enpass(vault):
    out = subprocess.check_output(
        [
            ENPASSCLI,
            "-json",
            "-detailed",
            "-biometric",
            "-remember",
            "-nonInteractive",
            f"-vault={vault}",
            "show",
        ],
        stderr=subprocess.DEVNULL,
        timeout=120,
    )
    entries = json.loads(out)
    return entries if isinstance(entries, list) else []


def enpass_fields(entry):
    fields = entry.get("fields") or []
    by_type = defaultdict(list)
    for field in fields:
        by_type[field.get("type") or ""].append(field)

    def first(*types):
        for kind in types:
            for field in by_type.get(kind, []):
                value = field.get("value")
                if value not in (None, ""):
                    return str(value)
        return ""

    username = first("username", "email") or (entry.get("subtitle") or "")
    password = first("password")
    url = first("url")
    notes = ""
    for field in by_type.get("text", []):
        if re.fullmatch(r"notes?", (field.get("label") or "").strip(), re.I):
            notes = str(field.get("value") or "")
            break
    totp = first("totp")
    if totp and not totp.startswith("otpauth://"):
        issuer = entry.get("title") or ""
        label = quote(f"{issuer}:{username}" if username else issuer)
        totp = f"otpauth://totp/{label}?secret={quote(totp)}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
    return {
        "title": str(entry.get("title") or "").strip(),
        "category": str(entry.get("category") or "").strip().lower(),
        "url": url,
        "username": username.strip(),
        "password": password,
        "notes": notes.strip(),
        "totp": totp.strip(),
        "uuid": str(entry.get("uuid") or ""),
    }


def load_apple(path):
    rows = []
    with open(path, encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rows.append(
                {
                    "title": str(row.get("Title") or "").strip(),
                    "url": str(row.get("URL") or "").strip(),
                    "username": str(row.get("Username") or "").strip(),
                    "password": str(row.get("Password") or ""),
                    "notes": str(row.get("Notes") or "").strip(),
                    "totp": str(row.get("OTPAuth") or "").strip(),
                }
            )
    return rows


def key_of(item):
    h = host(item.get("url"))
    user = (item.get("username") or "").strip().lower()
    title = (item.get("title") or "").strip().lower()
    if h:
        return (h, user)
    return ("title:" + title if title else "", user)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apple-csv", default="")
    parser.add_argument("--vault", default=DEFAULT_VAULT)
    parser.add_argument("--out", default="")
    parser.add_argument("--apply-enpass", action="store_true")
    args = parser.parse_args()

    apple_csv = args.apple_csv or find_apple_csv()
    if not apple_csv:
        sys.exit(
            "No Apple Passwords CSV found in Downloads, Documents or Desktop (last 3 days). "
            "Export it from Passwords: File > Export All Passwords to File..."
        )

    outdir = args.out or os.path.join(STATE, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    os.makedirs(outdir, mode=0o700, exist_ok=True)
    os.chmod(outdir, 0o700)

    apple = load_apple(apple_csv)
    raw_entries = load_enpass(args.vault)
    enpass = [enpass_fields(e) for e in raw_entries]
    # Apple's importer takes website logins; keep login and password categories
    # with a URL and a password.
    exportable = [e for e in enpass if e["category"] in ("login", "password") and host(e["url"])]

    apple_by_key = defaultdict(list)
    for row in apple:
        apple_by_key[key_of(row)].append(row)
    enpass_by_key = defaultdict(list)
    for row in exportable:
        enpass_by_key[key_of(row)].append(row)

    same = []
    conflicts = []
    notes_totp = []
    enpass_only = []
    apple_only = []

    for key, rows in apple_by_key.items():
        if key not in enpass_by_key:
            apple_only.extend(rows)

    for key, rows in enpass_by_key.items():
        partner = apple_by_key.get(key)
        if not partner:
            enpass_only.extend(rows)
            continue
        # Compare every pairing; anything ambiguous is a conflict.
        if len(rows) > 1 or len(partner) > 1:
            conflicts.append({"key": key, "enpass": rows, "apple": partner, "why": "multiple entries share key"})
            continue
        e, a = rows[0], partner[0]
        if e["password"] != a["password"]:
            conflicts.append({"key": key, "enpass": [e], "apple": [a], "why": "password differs"})
        elif e["totp"] != a["totp"] or e["notes"] != a["notes"]:
            notes_totp.append({"key": key, "enpass": e, "apple": a})
        else:
            same.append({"key": key, "enpass": e, "apple": a})

    # Enpass-only: write Apple CSV. Changed Enpass entries need a replace in
    # Passwords; keep them separate so a plain import does not silently skip.
    apple_new_csv = os.path.join(outdir, "enpass-to-apple-new.csv")
    with open(apple_new_csv, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(APPLE_HEADER)
        for e in sorted(enpass_only, key=lambda x: (x["title"].lower(), x["url"])):
            writer.writerow([e["title"], e["url"], e["username"], e["password"], e["notes"], e["totp"]])
    os.chmod(apple_new_csv, 0o600)

    enpass_add = [
        {
            "title": a["title"],
            "login": a["username"],
            "password": a["password"],
            "url": a["url"],
            "notes": a["notes"],
            "totp": a["totp"],
        }
        for a in sorted(apple_only, key=lambda x: (x["title"].lower(), x["url"]))
    ]
    enpass_add_json = os.path.join(outdir, "apple-to-enpass-new.json")
    with open(enpass_add_json, "w", encoding="utf-8") as fh:
        json.dump(enpass_add, fh, indent=2)
    os.chmod(enpass_add_json, 0o600)

    report = {
        "apple_csv": apple_csv,
        "apple_rows": len(apple),
        "enpass_entries": len(enpass),
        "enpass_exportable": len(exportable),
        "same": len(same),
        "enpass_only": len(enpass_only),
        "apple_only": len(apple_only),
        "conflicts": [
            {
                "key": list(c["key"]),
                "why": c["why"],
                "titles": [x["title"] for x in c["enpass"]],
                "apple_titles": [x["title"] for x in c["apple"]],
            }
            for c in conflicts
        ],
        "same_key_fields_differ": [
            {"key": list(x["key"]), "title": x["enpass"]["title"]} for x in notes_totp
        ],
        "apple_only_titles": [a["title"] for a in apple_only],
        "enpass_only_titles": [e["title"] for e in enpass_only],
    }
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    summary = {k: report[k] for k in (
        "apple_rows", "enpass_entries", "enpass_exportable", "same", "enpass_only",
        "apple_only", "conflicts", "same_key_fields_differ", "apple_only_titles")}
    if report["enpass_only"] <= 30:
        summary["enpass_only_titles"] = report["enpass_only_titles"]
    print(json.dumps(summary, indent=2))
    print("outdir", outdir)

    if args.apply_enpass and enpass_add:
        applied = 0
        failed = []
        for row in enpass_add:
            cmd = [
                ENPASSCLI, "-biometric", "-remember", "-nonInteractive", "-log", "error",
                f"-vault={args.vault}", "-title", row["title"], "-password", row["password"],
            ]
            if row["login"]:
                cmd += ["-login", row["login"]]
            if row["url"]:
                cmd += ["-url", row["url"]]
            if row["notes"]:
                cmd += ["-notes", row["notes"]]
            cmd += ["create"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if result.returncode == 0:
                applied += 1
            else:
                failed.append({"title": row["title"], "error": (result.stderr or result.stdout).strip()[:160]})
        print("enpass_added", applied, "failed", len(failed))
        for item in failed:
            print("  failed:", item["title"], "-", item["error"])


if __name__ == "__main__":
    main()
