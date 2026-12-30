export type FloatingReferencePayload = {
  id?: string;
  title: string;
  username?: string;
  url?: string;
  password?: string;
  notes?: string;
};

export type FloatingReferenceSourceField = {
  type: string;
  value?: string;
};

export type FloatingReferenceSourceEntry = {
  uuid?: string;
  title: string;
  subtitle?: string;
  note?: string;
  fields: FloatingReferenceSourceField[];
};

function firstValue(entry: FloatingReferenceSourceEntry, ...types: string[]): string {
  for (const type of types) {
    const field = (entry.fields ?? []).find((item) => item.type === type && (item.value ?? "").trim() !== "");
    if (field?.value) return field.value;
  }
  return "";
}

/**
 * Build the payload for ScreenDropX's selectable floating reference card:
 * title plus the key fields only (username, URL, password, notes).
 */
export function buildFloatingReferencePayload(entry: FloatingReferenceSourceEntry): FloatingReferencePayload {
  const title = (entry.title ?? "").trim();
  if (!title) throw new Error("Entry has no title");
  const username = (firstValue(entry, "username", "email") || entry.subtitle || "").trim();
  const url = firstValue(entry, "url").trim();
  const password = firstValue(entry, "password");
  const notes = (entry.note ?? "").trim();
  const payload: FloatingReferencePayload = { title };
  if (entry.uuid) payload.id = entry.uuid;
  if (username) payload.username = username;
  if (url) payload.url = url;
  if (password) payload.password = password;
  if (notes) payload.notes = notes;
  return payload;
}

/**
 * `screendropx://float-reference?data=<base64url(JSON)>` is handled by
 * ScreenDropX directly, so no clipboard or temporary plaintext file is used.
 */
export function floatingReferenceURL(payload: FloatingReferencePayload): string {
  const encoded = Buffer.from(JSON.stringify(payload), "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  return `screendropx://float-reference?data=${encoded}`;
}
