// Package contents are attacker-controlled. React already escapes HTML; this additionally
// makes invisible characters visible, so evidence cannot be disguised with bidirectional
// overrides ("Trojan Source") or hidden control characters (threat model T5).

const INVISIBLE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g;

export function revealInvisible(text: string): string {
  return text.replace(
    INVISIBLE,
    (ch) => `⟦U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}⟧`,
  );
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null) return "unknown";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} kB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "unknown";
  return new Date(iso).toISOString().slice(0, 10);
}

export function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}
