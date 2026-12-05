// The user drawer's helpers (pure, unit-tested in tests/user-form.test.ts).

import type { AttributeKey } from "@/lib/types";

/** The profile keys with a field of their own in the drawer (standard OIDC claims): never "other attributes". */
export const NAMED_KEYS = ["name", "given_name", "family_name"] as const;
export type NamedKey = (typeof NAMED_KEYS)[number];

/**
 * The profile the drawer sends: its named fields (trimmed; empty means
 * absent) and the other attributes.
 */
export function profileOf(
  named: Record<NamedKey, string>,
  extra: { key: string; value: string }[],
): Record<string, string> {
  const next: Record<string, string> = {};
  for (const k of NAMED_KEYS) if (named[k].trim()) next[k] = named[k].trim();
  for (const { key, value } of extra) if (key.trim()) next[key.trim()] = value;
  return next;
}

/** A profile value as the text of an input: objects become JSON, not "[object Object]". */
export function attributeText(v: unknown): string {
  if (v == null) return "";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return JSON.stringify(v);
}

/**
 * Profile changes for PATCH /users/{id}: new and changed keys with their
 * value, removed keys as null (the API merges the profile).
 */
export function profilePatch(
  before: Record<string, unknown>,
  named: Record<NamedKey, string>,
  extra: { key: string; value: string }[],
): Record<string, string | null> {
  const next = profileOf(named, extra);
  const patch: Record<string, string | null> = {};
  // Compared as the drawer shows them: an untouched 1234 is not the text "1234" sent back.
  for (const [k, v] of Object.entries(next)) if (!(k in before) || attributeText(before[k]) !== v) patch[k] = v;
  for (const k of Object.keys(before)) if (!(k in next) && attributeText(before[k]) !== "") patch[k] = null;
  return patch;
}

/**
 * The attribute keys to offer for what was typed: those containing it (any
 * case), minus the keys already on this user. `all` arrives most used first
 * and keeps that order.
 */
export function suggestKeys(all: AttributeKey[], typed: string, taken: string[]): AttributeKey[] {
  const q = typed.trim().toLowerCase();
  return all.filter((k) => !taken.includes(k.key) && k.key.toLowerCase().includes(q));
}

/** Same members, any order. */
export function sameSet(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((x) => b.includes(x));
}
