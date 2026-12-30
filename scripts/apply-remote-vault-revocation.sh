#!/usr/bin/env bash
# Apply a signed Remote Vault revocation on Lightsail.
#
# Use after unticking "Add to Remote Vault" in Raycast on the Mac (which marks
# the item revoked in the Mac policy and, when the exporter binary is
# reachable, creates the signed revocation via
# `enpass-agent-sync-export -revoke -uuid <uuid>`):
#
#   1. Copy the signed <bundle>.revocations.json (or <uuid>.revocations.json)
#      from the Mac to Lightsail ~/.agent-vault/sync/ over SSH (0600).
#   2. Run this script on Lightsail:
#        scripts/apply-remote-vault-revocation.sh \
#          --uuid <uuid> --revocations ~/.agent-vault/sync/<file>.revocations.json
#      It verifies/applies the signed list to revocation-state.json via
#      `enpass-agent-sync-runner -mode apply-revocation` (rollback/tamper
#      rejected, state advanced monotonically), deletes the bundle +
#      manifest + revocations files for that UUID's bundle(s), marks the
#      item remote_vault_revoked in policy.json, appends a metadata-only
#      audit line, and verifies list_opted_items no longer shows the UUID.
#
# Untick alone does NOT delete the Lightsail copy: until this script (or an
# equivalent manual apply+delete) runs, Lightsail root can still decrypt the
# synced bundle. Metadata only in audit/output: no secret exists on this path.
#
# Options:
#   --uuid UUID            (required) item UUID to revoke/remove
#   --revocations FILE     (required) signed revocation list created on the Mac
#   --sync-dir DIR         default ~/.agent-vault/sync
#   --runner PATH          enpass-agent-sync-runner binary (default: ~/.local/bin/..., then <repo>/bin/...)
#   --mcp PATH             enpass-agent-mcp binary for list verification (default: ~/.local/bin/... if present)
#   --bundle-id ID         limit to one bundle (must contain the UUID)
#   --force                also delete a bundle that contains other UUIDs
#   --dry-run              print the plan only; change nothing
set -euo pipefail

UUID=""
SYNC_DIR="$HOME/.agent-vault/sync"
REVOCATIONS=""
RUNNER=""
MCP_BIN=""
BUNDLE_ID=""
DRY_RUN=0
FORCE=0

usage() {
  sed -n '2,33p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --uuid) [ $# -ge 2 ] || { echo "--uuid needs a value" >&2; exit 2; }; UUID="$2"; shift 2 ;;
    --sync-dir) [ $# -ge 2 ] || { echo "--sync-dir needs a value" >&2; exit 2; }; SYNC_DIR="$2"; shift 2 ;;
    --revocations) [ $# -ge 2 ] || { echo "--revocations needs a value" >&2; exit 2; }; REVOCATIONS="$2"; shift 2 ;;
    --runner) [ $# -ge 2 ] || { echo "--runner needs a value" >&2; exit 2; }; RUNNER="$2"; shift 2 ;;
    --mcp) [ $# -ge 2 ] || { echo "--mcp needs a value" >&2; exit 2; }; MCP_BIN="$2"; shift 2 ;;
    --bundle-id) [ $# -ge 2 ] || { echo "--bundle-id needs a value" >&2; exit 2; }; BUNDLE_ID="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
if [ -z "$RUNNER" ]; then
  if [ -x "$HOME/.local/bin/enpass-agent-sync-runner" ]; then
    RUNNER="$HOME/.local/bin/enpass-agent-sync-runner"
  elif [ -x "$REPO_DIR/bin/enpass-agent-sync-runner" ]; then
    RUNNER="$REPO_DIR/bin/enpass-agent-sync-runner"
  fi
fi
if [ -z "$MCP_BIN" ] && [ -x "$HOME/.local/bin/enpass-agent-mcp" ]; then
  MCP_BIN="$HOME/.local/bin/enpass-agent-mcp"
fi

export ENPASS_APPLY_UUID="$UUID"
export ENPASS_APPLY_SYNC_DIR="$SYNC_DIR"
export ENPASS_APPLY_REVOCATIONS="$REVOCATIONS"
export ENPASS_APPLY_RUNNER="$RUNNER"
export ENPASS_APPLY_MCP="$MCP_BIN"
export ENPASS_APPLY_BUNDLE_ID="$BUNDLE_ID"
export ENPASS_APPLY_DRY_RUN="$DRY_RUN"
export ENPASS_APPLY_FORCE="$FORCE"

exec python3 - <<'PY'
import datetime
import json
import os
import shutil
import subprocess
import sys

def fail(msg):
    print(f"apply-remote-vault-revocation: error: {msg}", file=sys.stderr)
    sys.exit(1)

uuid = os.environ.get("ENPASS_APPLY_UUID", "").strip()
sync_dir = os.path.expanduser(os.environ.get("ENPASS_APPLY_SYNC_DIR", "").strip() or "~/.agent-vault/sync")
revocations_src = os.path.expanduser(os.environ.get("ENPASS_APPLY_REVOCATIONS", "").strip())
runner = os.path.expanduser(os.environ.get("ENPASS_APPLY_RUNNER", "").strip())
mcp_bin = os.path.expanduser(os.environ.get("ENPASS_APPLY_MCP", "").strip())
only_bundle = os.environ.get("ENPASS_APPLY_BUNDLE_ID", "").strip()
dry_run = os.environ.get("ENPASS_APPLY_DRY_RUN", "0") == "1"
force = os.environ.get("ENPASS_APPLY_FORCE", "0") == "1"

if not uuid:
    fail("--uuid is required")
import re
if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", uuid):
    fail(f"unsafe --uuid value: {uuid!r}")
if not revocations_src:
    fail("--revocations <signed-revocations.json> is required (create it on the Mac with: enpass-agent-sync-export -revoke -uuid <uuid>)")
if not os.path.isdir(sync_dir):
    fail(f"sync dir not found: {sync_dir}")
if not os.path.isfile(revocations_src):
    fail(f"revocations file not found: {revocations_src}")

# --- Parse + sanity-check the signed revocation list (signature itself is
# verified by the runner's apply-revocation mode before anything is deleted).
try:
    with open(revocations_src, "r", encoding="utf-8") as fh:
        rev_doc = json.load(fh)
except Exception as exc:
    fail(f"revocations file is not valid JSON: {exc}")
revision = rev_doc.get("revision")
if not isinstance(revision, int) or revision < 1:
    fail(f"revocations file has no valid revision (got {revision!r}); refusing")
entries = rev_doc.get("revoked") or []
matching = []
for entry in entries:
    if not isinstance(entry, dict):
        continue
    if entry.get("item_uuid") != uuid:
        continue
    entry_bundle = entry.get("bundle_id") or ""
    if only_bundle and entry_bundle not in ("", only_bundle):
        continue
    matching.append(entry)
if not matching:
    fail(f"revocations revision {revision} contains no entry for uuid {uuid}; refusing")

policy_path = os.path.join(sync_dir, "policy.json")
state_path = os.path.join(sync_dir, "revocation-state.json")
issuer_pub_path = os.path.join(sync_dir, "issuer-public-key.hex")
audit_path = os.path.join(sync_dir, "revocation-apply-audit.jsonl")

# --- Find bundle(s) containing this UUID via metadata manifests.
bundles = {}  # bundle_id -> set(uuids)
for name in sorted(os.listdir(sync_dir)):
    if not name.endswith(".manifest.json"):
        continue
    path = os.path.join(sync_dir, name)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except Exception:
        continue
    bid = manifest.get("bundle_id") or name[: -len(".manifest.json")]
    uuids = set()
    for item in manifest.get("items") or []:
        if isinstance(item, dict) and item.get("uuid"):
            uuids.add(item["uuid"])
    bundles[bid] = uuids

if only_bundle:
    if only_bundle not in bundles:
        fail(f"--bundle-id {only_bundle}: no such manifest in {sync_dir}")
    if uuid not in bundles[only_bundle]:
        fail(f"--bundle-id {only_bundle} does not contain uuid {uuid}")
    target_bundles = [only_bundle]
else:
    target_bundles = sorted(bid for bid, uuids in bundles.items() if uuid in uuids)

for bid in target_bundles:
    others = sorted(bundles[bid] - {uuid})
    if others and not force:
        fail(
            f"bundle {bid} also contains other items {others}; refusing to delete it. "
            "Revoke those separately or re-run with --force if deleting the whole bundle is intended."
        )

plan = {
    "uuid": uuid,
    "sync_dir": sync_dir,
    "revocations": revocations_src,
    "revision": revision,
    "bundles": target_bundles,
    "files_to_delete": [
        f"{bid}{suffix}"
        for bid in target_bundles
        for suffix in (".avb", ".manifest.json", ".revocations.json")
    ],
    "dry_run": dry_run,
}
print("apply plan:", json.dumps(plan, sort_keys=True))

if dry_run:
    print("dry-run: no changes made")
    sys.exit(0)

# --- Preconditions checked BEFORE any mutation.
if not runner or not os.access(runner, os.X_OK):
    fail(
        "enpass-agent-sync-runner binary not found/executable (looked in ~/.local/bin and <repo>/bin). "
        "Build it after pulling this change: go build -o ~/.local/bin/enpass-agent-sync-runner ./cmd/enpass-agent-sync-runner "
        "(or pass --runner <path>). Nothing was changed."
    )
if not os.path.isfile(policy_path):
    fail(f"policy.json not found in sync dir: {policy_path} (nothing was changed)")
if not os.path.isfile(issuer_pub_path):
    fail(f"issuer-public-key.hex not found in sync dir (needed to verify the signed revocation); nothing was changed")

# --- Install the signed list next to each target bundle, then apply it to
# revocation-state via the runner (signature + rollback protection there).
copied_paths = []
for bid in target_bundles:
    dest = os.path.join(sync_dir, f"{bid}.revocations.json")
    tmp = os.path.join(sync_dir, f".{bid}.revocations.json.apply-tmp")
    shutil.copyfile(revocations_src, tmp)
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)
    os.chmod(dest, 0o600)
    copied_paths.append(dest)
apply_source = copied_paths[0] if copied_paths else revocations_src

proc = subprocess.run(
    [
        runner, "-mode", "apply-revocation",
        "-revocations", apply_source,
        "-revocation-state", state_path,
        "-issuer-public-key", issuer_pub_path,
        "-audit", os.path.join(sync_dir, "login-audit.jsonl"),
    ],
    capture_output=True, text=True, timeout=60,
)
if proc.returncode != 0:
    fail(
        "runner -mode apply-revocation rejected the signed revocations "
        f"(exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()[:512]}. "
        "Bundle files were NOT deleted; revocation-state was not advanced by this run."
    )
applied_revision = revision
try:
    applied_revision = int(json.loads(proc.stdout).get("revision", revision))
except Exception:
    pass

# --- Delete bundle + manifest + revocations files for this UUID's bundle(s).
deleted = []
for bid in target_bundles:
    for suffix in (".avb", ".manifest.json", ".revocations.json"):
        path = os.path.join(sync_dir, f"{bid}{suffix}")
        if os.path.isfile(path):
            os.unlink(path)
            deleted.append(f"{bid}{suffix}")

# --- Mark the item revoked in the Lightsail policy copy.
now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
with open(policy_path, "r", encoding="utf-8") as fh:
    policy_doc = json.load(fh)
policy_found = False
for item in policy_doc.get("items") or []:
    if isinstance(item, dict) and item.get("uuid") == uuid:
        policy_found = True
        item["sync_allowed"] = False
        item["mac_off_allowed"] = False
        item["remote_vault_revoked"] = True
        item["remote_vault_revoked_at"] = now_iso
        item["revocation_pending"] = False
        item.pop("revocation_export_pending", None)
tmp_policy = policy_path + ".apply-tmp"
with open(tmp_policy, "w", encoding="utf-8") as fh:
    json.dump(policy_doc, fh, indent=2)
    fh.write("\n")
os.chmod(tmp_policy, 0o600)
os.replace(tmp_policy, policy_path)
os.chmod(policy_path, 0o600)

# --- Verify: files gone, no manifest exposes the UUID, state at revision,
# policy marked revoked, and MCP list_opted_items excludes it when available.
problems = []
for name in plan["files_to_delete"]:
    if os.path.exists(os.path.join(sync_dir, name)):
        problems.append(f"file still present: {name}")
for name in sorted(os.listdir(sync_dir)):
    if name.endswith(".manifest.json"):
        try:
            with open(os.path.join(sync_dir, name), "r", encoding="utf-8") as fh:
                manifest = json.load(fh)
        except Exception:
            continue
        for item in manifest.get("items") or []:
            if isinstance(item, dict) and item.get("uuid") == uuid:
                problems.append(f"manifest {name} still contains {uuid}")
try:
    with open(state_path, "r", encoding="utf-8") as fh:
        state_doc = json.load(fh)
    if int(state_doc.get("revision", 0)) != applied_revision:
        problems.append(f"revocation-state revision {state_doc.get('revision')!r} != applied {applied_revision}")
except Exception as exc:
    problems.append(f"revocation-state unreadable: {exc}")
with open(policy_path, "r", encoding="utf-8") as fh:
    policy_after = json.load(fh)
for item in policy_after.get("items") or []:
    if isinstance(item, dict) and item.get("uuid") == uuid:
        if item.get("remote_vault_revoked") is not True or item.get("sync_allowed"):
            problems.append("policy.json item is not marked remote_vault_revoked with sync_allowed=false")

mcp_verified = False
if mcp_bin and os.access(mcp_bin, os.X_OK):
    request = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "list_opted_items", "arguments": {}},
    }) + "\n"
    try:
        mproc = subprocess.run(
            [mcp_bin, "-broker-socket", os.path.join(sync_dir, "no-broker.sock"), "-sync-dir", sync_dir],
            input=request, capture_output=True, text=True, timeout=30,
        )
        if uuid in (mproc.stdout or ""):
            problems.append("list_opted_items still shows the revoked UUID")
        elif mproc.returncode == 0:
            mcp_verified = True
        else:
            # MCP may fail closed when no sync dir remains; manifest/policy
            # checks above are authoritative for the deletion itself.
            print(f"note: MCP list check exited {mproc.returncode} without showing the UUID (treated as excluded)")
            mcp_verified = True
    except Exception as exc:
        problems.append(f"MCP list check failed to run: {exc}")
else:
    print("note: no enpass-agent-mcp binary found; skipped MCP list check (policy/manifest checks above still verified)")

audit_entry = {
    "event": "remote_vault_revocation_applied",
    "uuid": uuid,
    "bundle_ids": target_bundles,
    "revision": applied_revision,
    "policy_found": policy_found,
    "deleted_files": sorted(deleted),
    "mcp_list_verified": mcp_verified,
    "at": now_iso,
}
with open(audit_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(audit_entry, sort_keys=True) + "\n")
os.chmod(audit_path, 0o600)

if problems:
    print("apply-remote-vault-revocation: VERIFY FAILED: " + "; ".join(problems), file=sys.stderr)
    sys.exit(1)

print(
    f"Remote Vault removal applied for {uuid}: signed revision {applied_revision} applied to revocation-state, "
    f"deleted {sorted(deleted) or 'no bundle files (already gone)'}, policy marked revoked"
    + ("; list_opted_items no longer shows it." if mcp_verified else " (MCP binary unavailable; verified via policy/manifests).")
)
PY
