import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

/** Joins class names; later Tailwind classes win over earlier ones (shadcn/ui's helper). */
export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/** Same form content: strings compared trimmed, arrays in any order (no list of this console is ordered). */
export function sameContent(a: unknown, b: unknown): boolean {
  return JSON.stringify(normalized(a)) === JSON.stringify(normalized(b));
}

function normalized(v: unknown): unknown {
  if (typeof v === "string") return v.trim();
  if (Array.isArray(v)) return v.map((x) => JSON.stringify(normalized(x))).sort((a, b) => a.localeCompare(b));
  if (v && typeof v === "object")
    return Object.fromEntries(
      Object.keys(v)
        .sort((a, b) => a.localeCompare(b))
        .map((k) => [k, normalized((v as Record<string, unknown>)[k])]),
    );
  return v;
}
