/* eslint-disable @typescript-eslint/no-var-requires */
const test = require("node:test");
const assert = require("node:assert/strict");

const core = require("../.test-build/floatingReferenceCore.js");

test("builds floating reference payload with key fields only", () => {
  const payload = core.buildFloatingReferencePayload({
    uuid: "entry-1",
    title: "Priority Pass Citi",
    subtitle: "fallback@example.com",
    note: "Membership 123\nRenews yearly",
    fields: [
      { type: "username", value: "rochak10+citipriority@gmail.com" },
      { type: "email", value: "other@example.com" },
      { type: "password", value: "secret-password" },
      { type: "url", value: "https://www.prioritypass.com/en/login" },
      { type: "text", label: "Field4", value: "SGP" },
      { type: "totp", value: "ABCDEF" },
    ],
  });
  assert.deepEqual(payload, {
    id: "entry-1",
    title: "Priority Pass Citi",
    username: "rochak10+citipriority@gmail.com",
    url: "https://www.prioritypass.com/en/login",
    password: "secret-password",
    notes: "Membership 123\nRenews yearly",
  });
});

test("falls back to email or subtitle and omits empty fields", () => {
  assert.deepEqual(
    core.buildFloatingReferencePayload({
      title: "Email only",
      subtitle: "subtitle@example.com",
      fields: [{ type: "email", value: "email@example.com" }],
    }),
    { title: "Email only", username: "email@example.com" },
  );
  assert.deepEqual(
    core.buildFloatingReferencePayload({
      title: "Subtitle only",
      subtitle: "subtitle@example.com",
      fields: [],
    }),
    { title: "Subtitle only", username: "subtitle@example.com" },
  );
});

test("builds a base64url screendropx URL that round-trips the payload", () => {
  const payload = { id: "id-1", title: "API key", password: "abc+/=~" };
  const url = core.floatingReferenceURL(payload);
  assert.match(url, /^screendropx:\/\/float-reference\?data=[A-Za-z0-9_-]+$/);
  const encoded = url.split("data=")[1];
  const padded = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (encoded.length % 4)) % 4);
  assert.deepEqual(JSON.parse(Buffer.from(padded, "base64").toString("utf8")), payload);
});
