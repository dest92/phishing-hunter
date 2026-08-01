import type { ScanLogRow } from '@/lib/domains';
import { hoursSince, relativeTime } from '@/lib/format';

import { HeaderActions } from './HeaderActions';

/**
 * Top-of-console status strip: what we are watching, how the scanner is doing,
 * and the triage backlog at a glance.
 */
export function Header({
  counts,
  recent24h,
  latestScan,
  keywords,
  tlds,
  now,
}: {
  counts: Record<string, number>;
  recent24h: number;
  latestScan: ScanLogRow | null;
  keywords: string[];
  tlds: string[];
  /** Database clock; see getServerTime(). */
  now: number;
}) {
  // The scanner is expected every 15 minutes; an hour of silence means the
  // scheduler stopped, which is the failure mode you actually need to notice.
  const scanAgeHours = hoursSince(latestScan?.ran_at, now);
  const healthy = scanAgeHours < 1;

  return (
    <header className="mb-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-lg tracking-tight text-(--color-accent)">
            phishing<span className="text-(--color-muted)">-</span>hunter
          </h1>
          <p className="mt-1 max-w-2xl text-xs text-(--color-muted)">
            Watching <span className="text-(--color-ink)">{keywords.length}</span> keyword
            {keywords.length === 1 ? '' : 's'} across{' '}
            <span className="text-(--color-ink)">
              {tlds.length > 0 ? tlds.map((tld) => `.${tld}`).join(' ') : 'all TLDs'}
            </span>{' '}
            in Certificate Transparency.
          </p>
        </div>

        <HeaderActions />
      </div>

      <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
        <Stat label="total" value={counts.total ?? 0} />
        <Stat label="last 24h" value={recent24h} tone={recent24h > 0 ? 'danger' : 'default'} />
        <Stat
          label="new"
          value={counts.new ?? 0}
          tone={(counts.new ?? 0) > 0 ? 'warn' : 'default'}
        />
        <Stat label="confirmed" value={counts.confirmed ?? 0} tone="danger" />
        <Stat label="taken down" value={counts.taken_down ?? 0} tone="accent" />
        <Stat label="false positive" value={counts.false_positive ?? 0} />
      </div>

      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 rounded border border-(--color-line) bg-(--color-panel) px-3 py-2 text-xs">
        <span className="flex items-center gap-2">
          <span
            aria-hidden
            className={`inline-block size-2 rounded-full ${
              healthy ? 'bg-(--color-accent)' : 'bg-(--color-danger)'
            }`}
          />
          <span className={healthy ? 'text-(--color-accent)' : 'text-(--color-danger)'}>
            scanner {healthy ? 'healthy' : 'stale'}
          </span>
        </span>

        {latestScan ? (
          <>
            <Meta label="last run" value={`${relativeTime(latestScan.ran_at, now)} ago`} />
            <Meta
              label="terms"
              value={`${latestScan.terms_ok} ok / ${latestScan.terms_failed} failed`}
              tone={latestScan.terms_failed > latestScan.terms_ok ? 'warn' : 'default'}
            />
            <Meta label="found" value={String(latestScan.new_domains)} />
            <Meta
              label="duration"
              value={
                latestScan.duration_ms ? `${(latestScan.duration_ms / 1000).toFixed(1)}s` : '—'
              }
            />
          </>
        ) : (
          <span className="text-(--color-muted)">
            No scan recorded yet — point your scheduler at /api/cron/scan, or press “Scan now”.
          </span>
        )}
      </div>
    </header>
  );
}

function Stat({
  label,
  value,
  tone = 'default',
}: {
  label: string;
  value: number;
  tone?: 'default' | 'warn' | 'danger' | 'accent';
}) {
  const toneClass = {
    default: 'text-(--color-ink)',
    warn: 'text-(--color-warn)',
    danger: 'text-(--color-danger)',
    accent: 'text-(--color-accent)',
  }[tone];

  return (
    <div className="rounded border border-(--color-line) bg-(--color-panel) px-3 py-2">
      <div className={`text-xl leading-none ${value === 0 ? 'text-(--color-muted)' : toneClass}`}>
        {value}
      </div>
      <div className="mt-1 text-[11px] text-(--color-muted)">{label}</div>
    </div>
  );
}

function Meta({
  label,
  value,
  tone = 'default',
}: {
  label: string;
  value: string;
  tone?: 'default' | 'warn';
}) {
  return (
    <span className="text-(--color-muted)">
      {label}:{' '}
      <span className={tone === 'warn' ? 'text-(--color-warn)' : 'text-(--color-ink)'}>
        {value}
      </span>
    </span>
  );
}
