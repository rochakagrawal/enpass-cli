export type FloatingReferenceField = {
  label: string;
  value: string;
  monospaced?: boolean;
};

export type FloatingReferencePayload = {
  id?: string;
  title: string;
  fields: FloatingReferenceField[];
};

export type FloatingReferenceSourceField = {
  type: string;
  label?: string;
  value?: string;
};

export type FloatingReferenceSourceEntry = {
  uuid?: string;
  title: string;
  note?: string;
  fields: FloatingReferenceSourceField[];
};

const TYPE_LABELS: Record<string, string> = {
  username: "Username",
  email: "Email",
  password: "Password",
  url: "URL",
  totp: "TOTP",
  note: "Notes",
  phone: "Phone",
  numeric: "Number",
  date: "Date",
  text: "Text",
  pin: "PIN",
  ccName: "Cardholder",
  ccType: "Card Type",
  ccNumber: "Card Number",
  ccCvc: "CVC",
  ccPin: "PIN",
  ccExpiry: "Expiry Date",
  ccBankname: "Bank",
  ccTxnpassword: "Transaction Password",
  ccValidfrom: "Valid From",
};

const MONOSPACED_TYPES = new Set([
  "password",
  "totp",
  "pin",
  "ccNumber",
  "ccCvc",
  "ccPin",
  "ccExpiry",
  "ccTxnpassword",
]);

function typeLabel(type: string, fallbackIndex: number): string {
  return TYPE_LABELS[type] ?? `Field ${fallbackIndex}`;
}

/**
 * Build the payload for ScreenDropX's selectable floating reference card:
 * every non-empty field in its original vault order, plus notes. Labels are
 * the entry's own labels; unlabeled fields fall back to a plain type name.
 */
export function buildFloatingReferencePayload(entry: FloatingReferenceSourceEntry): FloatingReferencePayload {
  const title = (entry.title ?? "").trim();
  if (!title) throw new Error("Entry has no title");
  const fields: FloatingReferenceField[] = [];
  for (const field of entry.fields ?? []) {
    if (field.type === "section") continue;
    const value = field.value ?? "";
    if (!value.trim()) continue;
    const label = (field.label ?? "").trim() || typeLabel(field.type, fields.length + 1);
    const out: FloatingReferenceField = { label, value };
    if (MONOSPACED_TYPES.has(field.type)) out.monospaced = true;
    fields.push(out);
  }
  const notes = (entry.note ?? "").trim();
  if (notes) fields.push({ label: "Notes", value: notes });
  const payload: FloatingReferencePayload = { title, fields };
  if (entry.uuid) payload.id = entry.uuid;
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
