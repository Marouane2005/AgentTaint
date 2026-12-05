import { parseTs } from "@/lib/derive";

/** "2026-12-05 21:41 UTC" for a timestamp from the Pro API; "—" when missing or unreadable. */
export function formatUtcDateTime(value: string | null | undefined): string {
  const ms = parseTs(value);
  if (!Number.isFinite(ms)) return "—";
  return `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}
