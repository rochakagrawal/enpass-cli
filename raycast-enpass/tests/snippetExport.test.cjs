/* eslint-disable @typescript-eslint/no-var-requires */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const core = require("../.test-build/snippetExportCore.js");

function entry(title, fields, note) {
  return { uuid: title, title, note, fields };
}
const pw = (value = "secret") => ({ type: "password", sensitive: true, value });
const section = () => ({ type: "section" });

test("includes password-only API/title entries and marked Raycast imports", () => {
  const entries = [
    entry("Vibe CI password", [pw("vibe-key"), section()], "Imported from Raycast snippet"),
    entry(";exp2", [pw("exp-key")], "Imported from Raycast snippet (keyword: ;exp2)"),
    entry("MDB List API Key new 2026", [pw("mdb-key"), section()]),
    entry("Trakt Client ID", [pw("trakt-id")]),
  ];
  const items = core.collectSnippetExportItems(entries);
  assert.deepEqual(items, [
    { name: ";exp2", text: "exp-key", keyword: ";exp2" },
    { name: "MDB List API Key new 2026", text: "mdb-key" },
    { name: "Trakt Client ID", text: "trakt-id" },
    { name: "Vibe CI password", text: "vibe-key" },
  ]);
});

test("excludes website logins, bank statements and anything with URL/username/email", () => {
  const entries = [
    entry("SC SG Rochak eStatement", [pw("statement-password")]),
    entry("Google Password Manager Passkey Pop", [pw("passkey-secret")]),
    entry("Vibe API key", [pw("key"), { type: "url", value: "https://example.com" }]),
    entry("Some API key", [pw("key"), { type: "username", value: "me" }]),
    entry("Some API key", [pw("key"), { type: "email", value: "me@example.com" }]),
    entry("Some API key", [pw("key"), { type: "text", value: "extra" }]),
    entry("Some API key", [pw(""), section()]),
    entry("Some API key", [{ type: "url", value: "https://example.com" }, section()]),
  ];
  assert.deepEqual(core.collectSnippetExportItems(entries), []);
});

test("marker does not bypass the password-only rule", () => {
  const entries = [
    entry(
      "Marked login",
      [pw("secret"), { type: "url", value: "https://example.com" }],
      "Imported from Raycast snippet",
    ),
    entry("Marked login", [pw("secret"), { type: "username", value: "me" }], "Imported from Raycast snippet"),
  ];
  assert.deepEqual(core.collectSnippetExportItems(entries), []);
});

test("writes a private Raycast-compatible snippets JSON file", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "snippet-export-test-"));
  const outDir = path.join(dir, "Enpass Snippets");
  const result = core.writeSnippetExport(
    outDir,
    [
      { name: "b", text: "two" },
      { name: "a", text: "one", keyword: ";a" },
    ],
    new Date(2026, 11, 26, 17, 5, 54),
  );
  assert.equal(result.count, 2);
  assert.equal(result.path, path.join(outDir, "Snippets 2026-12-26 17.05.54.json"));
  assert.equal(fs.statSync(result.path).mode & 0o777, 0o600);
  const parsed = JSON.parse(fs.readFileSync(result.path, "utf8"));
  assert.deepEqual(parsed, [
    { name: "b", text: "two" },
    { name: "a", text: "one", keyword: ";a" },
  ]);
  assert.throws(() => core.writeSnippetExport(outDir, [], new Date()), /No snippet items/);
});
