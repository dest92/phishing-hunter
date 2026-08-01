'use client';

import { useEffect, useRef, useState } from 'react';

import type { DomainRow, DomainStatus } from '@/lib/domains';
import { STATUS_LABELS, defang, hoursSince, relativeTime } from '@/lib/format';

/**
 * Small presentational pieces shared by the desktop table and the mobile card
 * list. Keeping them here means the two layouts cannot drift apart — a change
 * to how a domain or a status is rendered lands in both at once.
 */

/** Detected within this many hours counts as "hot" and gets the loud treatment. */
export const FRESH_HOURS = 24;

export function isFresh(row: DomainRow, now: number): boolean {
  return hoursSince(row.first_seen, now) < FRESH_HOURS;
}

/**
 * A domain name, defanged and deliberately not a link.
 *
 * Every hostname here is live phishing infrastructure. Rendering `a[.]b`
 * as plain text means a mis-click cannot load it, and copying a row into a
 * ticket stays safe. The raw form is available behind an explicit action.
 */
export function DomainName({ domain, fresh }: { domain: string; fresh: boolean }) {
  return (
    <span className={`break-all ${fresh ? 'text-(--color-danger)' : 'text-(--color-ink)'}`}>
      {defang(domain)}
    </span>
  );
}

export function FreshDot({ fresh }: { fresh: boolean }) {
  if (!fresh) return <span aria-hidden className="inline-block size-1.5 shrink-0" />;
  return (
    <span
      title={`detected in the last ${FRESH_HOURS} hours`}
      className="inline-block size-1.5 shrink-0 rounded-full bg-(--color-danger)"
    >
      <span className="sr-only">detected in the last {FRESH_HOURS} hours</span>
    </span>
  );
}

export function CopyButton({
  value,
  label = 'copy raw',
  className = '',
}: {
  value: string;
  /** Short verb for the control; the value itself may be a whole document. */
  label?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  return (
    <button
      type="button"
      title={label}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        } catch {
          /* clipboard unavailable (insecure context, denied permission) */
        }
      }}
      className={`text-[11px] transition-colors ${
        copied ? 'text-(--color-accent)' : 'text-(--color-muted) hover:text-(--color-accent)'
      } ${className}`}
    >
      {copied ? '✓ copied' : label}
    </button>
  );
}

/**
 * Row selection checkbox. Uses a native input so keyboard, screen readers and
 * form semantics come for free.
 */
export function SelectBox({
  checked,
  label,
  onChange,
  indeterminate = false,
}: {
  checked: boolean;
  label: string;
  onChange: () => void;
  indeterminate?: boolean;
}) {
  // `indeterminate` is a DOM property, not an attribute, so it has to be set
  // through a ref rather than in JSX.
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = indeterminate && !checked;
  }, [indeterminate, checked]);

  return (
    <input
      ref={ref}
      type="checkbox"
      checked={checked}
      onChange={onChange}
      aria-label={label}
      className="size-3.5 shrink-0 cursor-pointer accent-(--color-accent)"
    />
  );
}

export function MatchBadge({ distance }: { distance: number }) {
  if (distance === 0) {
    return <span className="text-(--color-muted)">substring</span>;
  }
  return (
    <span
      className="text-(--color-warn)"
      title={`Levenshtein distance ${distance} from the keyword`}
    >
      typo·{distance}
    </span>
  );
}

/**
 * Registration age. The single strongest signal we have, so it is colour-coded:
 * a domain registered in the last two days is almost never innocent.
 */
export function DomainAge({ days }: { days: number | null }) {
  if (days === null) {
    return (
      <span className="text-(--color-muted)" title="Run an inspection to resolve the age">
        —
      </span>
    );
  }
  const tone =
    days <= 2
      ? 'text-(--color-danger)'
      : days <= 30
        ? 'text-(--color-warn)'
        : 'text-(--color-muted)';
  return <span className={tone}>{days}d old</span>;
}

const STATUS_TONE: Record<string, string> = {
  new: 'text-(--color-warn)',
  confirmed: 'text-(--color-danger)',
  false_positive: 'text-(--color-muted)',
  taken_down: 'text-(--color-accent)',
};

export function StatusSelect({
  row,
  statuses,
  disabled,
  onChange,
}: {
  row: DomainRow;
  statuses: DomainStatus[];
  disabled: boolean;
  onChange: (status: DomainStatus) => void;
}) {
  return (
    <select
      aria-label={`Status for ${row.domain}`}
      value={row.status}
      disabled={disabled}
      onChange={(event) => onChange(event.target.value as DomainStatus)}
      className={`w-full rounded border border-(--color-line) bg-(--color-bg) px-1.5 py-1 text-xs transition-colors focus:border-(--color-accent) focus:outline-none disabled:opacity-50 ${
        STATUS_TONE[row.status] ?? ''
      }`}
    >
      {statuses.map((status) => (
        <option key={status} value={status} className="text-(--color-ink)">
          {STATUS_LABELS[status] ?? status}
        </option>
      ))}
    </select>
  );
}

export function ExpandButton({
  open,
  domain,
  onClick,
}: {
  open: boolean;
  domain: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-expanded={open}
      aria-label={`${open ? 'Hide' : 'Show'} details for ${domain}`}
      className="rounded border border-(--color-line) px-2 py-1 text-xs text-(--color-muted) transition-colors hover:border-(--color-info)/50 hover:text-(--color-info)"
    >
      {open ? '−' : '+'}
    </button>
  );
}

export function Timing({ value, now }: { value: string | null; now: number }) {
  if (!value) return <span className="text-(--color-muted)">—</span>;
  return (
    <span className="text-(--color-muted)" title={new Date(value).toISOString()}>
      {relativeTime(value, now)}
    </span>
  );
}
