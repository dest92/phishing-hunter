/** Display helpers shared by server components, client components and alerts. */

/**
 * Defang a hostname: `persoonal.top` → `persoonal[.]top`.
 *
 * Everything in this tool is a live phishing domain. Rendering them defanged
 * (and never as anchors) means nobody visits one by mis-clicking a row, and
 * copied text stays safe to paste into a ticket or a chat.
 */
export function defang(domain: string): string {
  return domain.replace(/\./g, '[.]');
}

/** Compact relative time: "3m", "5h", "12d". */
export function relativeTime(value: string | null | undefined, now = Date.now()): string {
  if (!value) return '—';
  const timestamp = new Date(value).getTime();
  if (Number.isNaN(timestamp)) return '—';

  const seconds = Math.max(0, Math.floor((now - timestamp) / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours}h`;
  const days = Math.floor(hours / 24);
  if (days < 365) return `${days}d`;
  return `${Math.floor(days / 365)}y`;
}

export function hoursSince(value: string | null | undefined, now = Date.now()): number {
  if (!value) return Number.POSITIVE_INFINITY;
  const timestamp = new Date(value).getTime();
  if (Number.isNaN(timestamp)) return Number.POSITIVE_INFINITY;
  return (now - timestamp) / 3_600_000;
}

export const STATUS_LABELS: Record<string, string> = {
  new: 'new',
  confirmed: 'confirmed',
  false_positive: 'false positive',
  taken_down: 'taken down',
};
