/* eslint-disable @typescript-eslint/no-var-requires */
const test = require("node:test");
const assert = require("node:assert/strict");

const core = require("../.test-build/floatingReferenceCore.js");

test("includes every non-empty field in vault order plus notes", () => {
  const payload = core.buildFloatingReferencePayload({
    uuid: "passport-1",
    title: "Rochak Passport Singapore",
    note: "Renews 2030",
    fields: [
      { type: "text", value: "K12345678" },
      { type: "text", label: "Full Name", value: "ROCHAK AGRAWAL" },
      { type: "section" },
      { type: "date", label: "Expiry Date", value: "07/07/2030" },
      { type: "text", label: "Empty", value: "   " },
      { type: "password", label: "Password", value: "secret-password" },
    ],
  });
  assert.deepEqual(payload, {
    id: "passport-1",
    title: "Rochak Passport Singapore",
    fields: [
      { label: "Text", value: "K12345678" },
      { label: "Full Name", value: "ROCHAK AGRAWAL" },
      { label: "Expiry Date", value: "07/07/2030" },
      { label: "Password", value: "secret-password", monospaced: true },
      { label: "Notes", value: "Renews 2030" },
    ],
  });
});

test("uses plain type names for unlabeled fields", () => {
  const payload = core.buildFloatingReferencePayload({
    title: "Credit card",
    fields: [
      { type: "ccNumber", value: "4111111111111111" },
      { type: "ccExpiry", value: "12/30" },
      { type: "numeric", value: "123" },
      { type: "date", value: "01/01/2030" },
      { type: "customThing", value: "value" },
    ],
  });
  assert.deepEqual(payload.fields, [
    { label: "Card Number", value: "4111111111111111", monospaced: true },
    { label: "Expiry Date", value: "12/30", monospaced: true },
    { label: "Number", value: "123" },
    { label: "Date", value: "01/01/2030" },
    { label: "Field 5", value: "value" },
  ]);
});

test("builds a base64url screendropx URL that round-trips the payload", () => {
  const payload = {
    id: "id-1",
    title: "API key",
    fields: [{ label: "Password", value: "abc+/=~", monospaced: true }],
  };
  const url = core.floatingReferenceURL(payload);
  assert.match(url, /^screendropx:\/\/float-reference\?data=[A-Za-z0-9_-]+$/);
  const encoded = url.split("data=")[1];
  const padded = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (encoded.length % 4)) % 4);
  assert.deepEqual(JSON.parse(Buffer.from(padded, "base64").toString("utf8")), payload);
});
