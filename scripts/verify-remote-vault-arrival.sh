#!/usr/bin/env bash
# Verify Remote Vault bundles arrived on Lightsail (metadata only).
#
# Reads ~/.agent-vault/sync/*.manifest.json (website-login/api_key ".avb"
# bundles) plus the synced policy.json, and ~/.agent-vault/exported.json
# (".cms" manifest) when present. Prints item titles/kinds/fields/env names
# and bundle file names only — manifests contain no secret values, and this
# script never decrypts, prints bundle contents, or touches a browser.
#
# Exit 0 when at least one bundle manifest is present; exit 1 with a plain
# "not arrived" message otherwise (e.g. export was denied, the Mac-side sync
# failed, or the wrong directory was given).
set -euo pipefail

SYNC_DIR="${1:-$HOME/.agent-vault/sync}"
CMS_MANIFEST="${2:-$HOME/.agent-vault/exported.json}"

python3 - "$SYNC_DIR" "$CMS_MANIFEST" <<'PY'
import json
import pathlib
import sys

sync_dir = pathlib.Path(sys.argv[1]).expanduser()
cms_manifest = pathlib.Path(sys.argv[2]).expanduser()

found = []

policy_by_uuid = {}
policy_path = sync_dir / "policy.json"
if policy_path.is_file():
    try:
        policy = json.loads(policy_path.read_text())
        for item in policy.get("items", []):
            if isinstance(item, dict) and item.get("uuid"):
                policy_by_uuid[item["uuid"]] = item
    except Exception as exc:  # noqa: BLE001 - plain message below
        print(f"warning: could not parse {policy_path}: {exc}", file=sys.stderr)

if sync_dir.is_dir():
    for manifest_path in sorted(sync_dir.glob("*.manifest.json")):
        try:
            manifest = json.loads(manifest_path.read_text())
        except Exception as exc:  # noqa: BLE001
            print(f"warning: could not parse {manifest_path.name}: {exc}", file=sys.stderr)
            continue
        bundle_id = manifest.get("bundle_id", manifest_path.name[: -len(".manifest.json")])
        bundle_present = (sync_dir / f"{bundle_id}.avb").is_file()
        for item in manifest.get("items", []):
            uuid = item.get("uuid", "")
            pol = policy_by_uuid.get(uuid, {})
            kind = pol.get("kind") or "unknown (not in synced policy)"
            where = pol.get("origin") or item.get("env") or ""
            print(
                f'avb: title={item.get("title", "")!r} kind={kind} field={item.get("field", "")} '
                f'uuid={uuid} bundle={bundle_id}.avb present={str(bundle_present).lower()}'
                + (f" where={where}" if where else "")
            )
            found.append(bundle_id)

if cms_manifest.is_file():
    try:
        cms = json.loads(cms_manifest.read_text())
        for entry in cms.get("exports", []):
            print(
                f'cms: title={entry.get("item", "")!r} kind=api_key field={entry.get("field", "")} '
                f'uuid={entry.get("item_uuid", "")} file={entry.get("file", "")} env={entry.get("env", "")}'
            )
            found.append(entry.get("file", "cms"))
    except Exception as exc:  # noqa: BLE001
        print(f"warning: could not parse {cms_manifest}: {exc}", file=sys.stderr)

if not found:
    print(
        f"NOT ARRIVED: no .avb manifests in {sync_dir} and no .cms entries in {cms_manifest}. "
        "Plain meaning: the Mac export was denied/cancelled, its sync to Lightsail failed, "
        "or you are looking in the wrong directory. Check the Raycast export report on the Mac.",
        file=sys.stderr,
    )
    sys.exit(1)

print(f"ARRIVED: {len(found)} bundle item(s) present (metadata only; cross-check with list_opted_items).")
PY
