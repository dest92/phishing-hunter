'use client';

import { useRouter, useSearchParams } from 'next/navigation';
import { Fragment, useCallback, useState } from 'react';

import type { DomainRow, DomainStatus } from '@/lib/domains';
import type { InspectResult } from '@/lib/inspect';
import { STATUS_LABELS, defang, hoursSince, relativeTime } from '@/lib/format';

import { InspectPanel } from './InspectPanel';

/**
 * Triage table.
 *
 * Domains are rendered defanged and never as links — this list is live
 * phishing infrastructure and a stray click from an analyst's browser is both
 * a risk and a tip-off to the operator.
 */
export function DomainTable({
  initialDomains,
  statuses,
  activeStatus,
  activeSearch,
  page,
  pageSize,
  serverNow,
}: {
  initialDomains: DomainRow[];
  statuses: DomainStatus[];
  activeStatus: DomainStatus | null;
  activeSearch: string;
  page: number;
  pageSize: number;
  /** Database clock, so relative times are pure and hydrate identically. */
  serverNow: number;
}) {
  const router = useRouter();
  const searchParams = useSearchParams();

  const [rows, setRows] = useState<DomainRow[]>(initialDomains);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [search, setSearch] = useState(activeSearch);
  const [busy, setBusy] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  // One clock for the whole render, taken from the database. Relative times
  // refresh when the page does, which keeps render pure and hydration stable.
  const now = serverNow;

  const navigate = useCallback(
    (updates: Record<string, string | null>) => {
      const params = new URLSearchParams(searchParams.toString());
      for (const [key, value] of Object.entries(updates)) {
        if (value === null || value === '') params.delete(key);
        else params.set(key, value);
      }
      const query = params.toString();
      router.push(query ? `/?${query}` : '/');
    },
    [router, searchParams],
  );

  const patchDomain = useCallback(
    async (id: number, patch: { status?: DomainStatus; notes?: string | null }) => {
      setBusy(id);
      setError(null);
      try {
        const response = await fetch(`/api/domains/${id}`, {
          method: 'PATCH',
          credentials: 'same-origin',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(patch),
        });
        const data = (await response.json().catch(() => null)) as
          | { domain?: DomainRow; error?: string }
          | null;

        if (!response.ok || !data?.domain) {
          setError(data?.error ?? `Update failed (${response.status}).`);
          return;
        }
        const updated = data.domain;
        setRows((current) => current.map((row) => (row.id === id ? updated : row)));
      } catch {
        setError('Network error while saving.');
      } finally {
        setBusy(null);
      }
    },
    [],
  );

  const inspect = useCallback(async (id: number) => {
    setBusy(id);
    setError(null);
    try {
      const response = await fetch('/api/inspect', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ id }),
      });
      const data = (await response.json().catch(() => null)) as
        | { result?: InspectResult; error?: string }
        | null;

      if (!response.ok || !data?.result) {
        setError(data?.error ?? `Inspection failed (${response.status}).`);
        return;
      }
      const result = data.result;
      setRows((current) =>
        current.map((row) =>
          row.id === id
            ? { ...row, inspect_data: result, last_inspect: result.inspectedAt }
            : row,
        ),
      );
      setExpanded(id);
    } catch {
      setError('Network error during inspection.');
    } finally {
      setBusy(null);
    }
  }, []);

  return (
    <section>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by status">
          <FilterChip
            label="all"
            active={activeStatus === null}
            onClick={() => navigate({ status: null, page: null })}
          />
          {statuses.map((status) => (
            <FilterChip
              key={status}
              label={STATUS_LABELS[status] ?? status}
              active={activeStatus === status}
              onClick={() => navigate({ status, page: null })}
            />
          ))}
        </div>

        <form
          className="ml-auto flex items-center gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            navigate({ q: search || null, page: null });
          }}
        >
          <input
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="filter domain…"
            aria-label="Filter by domain"
            maxLength={80}
            className="w-48 rounded border border-(--color-line) bg-(--color-panel) px-2 py-1.5 text-xs focus:border-(--color-accent) focus:outline-none"
          />
          <button
            type="submit"
            className="rounded border border-(--color-line) px-2.5 py-1.5 text-xs text-(--color-muted) hover:text-(--color-ink)"
          >
            filter
          </button>
        </form>
      </div>

      {error ? (
        <p role="alert" className="mb-3 rounded border border-(--color-danger)/40 bg-(--color-danger)/10 px-3 py-2 text-xs text-(--color-danger)">
          {error}
        </p>
      ) : null}

      <div className="overflow-x-auto rounded border border-(--color-line) bg-(--color-panel)">
        <table className="w-full min-w-[900px] border-collapse text-left">
          <thead>
            <tr className="border-b border-(--color-line) text-[11px] uppercase tracking-wider text-(--color-muted)">
              <Th className="w-[34%]">domain</Th>
              <Th className="w-[12%]">keyword</Th>
              <Th className="w-[9%]">match</Th>
              <Th className="w-[9%]">detected</Th>
              <Th className="w-[9%]">cert</Th>
              <Th className="w-[10%]">age</Th>
              <Th className="w-[12%]">status</Th>
              <Th className="w-[5%]" />
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-3 py-10 text-center text-(--color-muted)">
                  Nothing here yet. Once the scanner runs, matching domains appear within minutes
                  of their certificate being logged.
                </td>
              </tr>
            ) : (
              rows.map((row) => {
                const fresh = hoursSince(row.first_seen, now) < 24;
                const isOpen = expanded === row.id;
                const inspectData = row.inspect_data;

                return (
                  <Fragment key={row.id}>
                    <tr
                      className={`border-b border-(--color-line)/60 align-top transition-colors hover:bg-(--color-panel-2) ${
                        isOpen ? 'bg-(--color-panel-2)' : ''
                      }`}
                    >
                      <Td>
                        <div className="flex items-start gap-2">
                          {fresh ? (
                            <span
                              aria-label="detected in the last 24 hours"
                              title="detected in the last 24 hours"
                              className="mt-1.5 inline-block size-1.5 shrink-0 rounded-full bg-(--color-danger)"
                            />
                          ) : (
                            <span aria-hidden className="mt-1.5 inline-block size-1.5 shrink-0" />
                          )}
                          <div className="min-w-0">
                            {/* Defanged, plain text: deliberately not a link. */}
                            <div className={`break-all ${fresh ? 'text-(--color-danger)' : 'text-(--color-ink)'}`}>
                              {defang(row.domain)}
                            </div>
                            <CopyButton value={row.domain} />
                          </div>
                        </div>
                      </Td>
                      <Td className="text-(--color-muted)">{row.keyword}</Td>
                      <Td>
                        {row.match_distance === 0 ? (
                          <span className="text-(--color-muted)">substring</span>
                        ) : (
                          <span className="text-(--color-warn)">typo·{row.match_distance}</span>
                        )}
                      </Td>
                      <Td className="text-(--color-muted)">{relativeTime(row.first_seen, now)}</Td>
                      <Td className="text-(--color-muted)">{relativeTime(row.cert_issued, now)}</Td>
                      <Td>
                        <DomainAge days={inspectData?.signals.domainAgeDays ?? null} />
                      </Td>
                      <Td>
                        <select
                          aria-label={`Status for ${row.domain}`}
                          value={row.status}
                          disabled={busy === row.id}
                          onChange={(event) =>
                            patchDomain(row.id, { status: event.target.value as DomainStatus })
                          }
                          className="w-full rounded border border-(--color-line) bg-(--color-bg) px-1.5 py-1 text-xs focus:border-(--color-accent) focus:outline-none disabled:opacity-50"
                        >
                          {statuses.map((status) => (
                            <option key={status} value={status}>
                              {STATUS_LABELS[status] ?? status}
                            </option>
                          ))}
                        </select>
                      </Td>
                      <Td>
                        <button
                          type="button"
                          onClick={() => setExpanded(isOpen ? null : row.id)}
                          aria-expanded={isOpen}
                          className="rounded border border-(--color-line) px-2 py-1 text-xs text-(--color-muted) hover:text-(--color-ink)"
                        >
                          {isOpen ? '−' : '+'}
                        </button>
                      </Td>
                    </tr>

                    {isOpen ? (
                      <tr className="border-b border-(--color-line)">
                        <td colSpan={8} className="bg-(--color-bg)/60 px-3 py-4">
                          <InspectPanel
                            row={row}
                            busy={busy === row.id}
                            onInspect={() => inspect(row.id)}
                            onSaveNotes={(notes) => patchDomain(row.id, { notes })}
                          />
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      <nav className="mt-3 flex items-center justify-between text-xs text-(--color-muted)">
        <span>
          page {page} · showing {rows.length}
        </span>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => navigate({ page: String(page - 1) })}
            className="rounded border border-(--color-line) px-2.5 py-1 hover:text-(--color-ink) disabled:opacity-30"
          >
            ← prev
          </button>
          <button
            type="button"
            disabled={rows.length < pageSize}
            onClick={() => navigate({ page: String(page + 1) })}
            className="rounded border border-(--color-line) px-2.5 py-1 hover:text-(--color-ink) disabled:opacity-30"
          >
            next →
          </button>
        </div>
      </nav>
    </section>
  );
}

function DomainAge({ days }: { days: number | null }) {
  if (days === null) return <span className="text-(--color-muted)">—</span>;
  // A domain registered in the last couple of days is the single strongest
  // signal we have, so it gets the loudest treatment.
  const tone =
    days <= 2 ? 'text-(--color-danger)' : days <= 30 ? 'text-(--color-warn)' : 'text-(--color-muted)';
  return <span className={tone}>{days}d old</span>;
}

function CopyButton({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        } catch {
          /* clipboard blocked; nothing to do */
        }
      }}
      className="mt-0.5 text-[11px] text-(--color-muted) hover:text-(--color-accent)"
    >
      {copied ? 'copied' : 'copy raw'}
    </button>
  );
}

function Th({ children, className = '' }: { children?: React.ReactNode; className?: string }) {
  return <th className={`px-3 py-2 font-normal ${className}`}>{children}</th>;
}

function Td({ children, className = '' }: { children?: React.ReactNode; className?: string }) {
  return <td className={`px-3 py-2.5 ${className}`}>{children}</td>;
}

function FilterChip({
  label,
  active,
  onClick,
}: {
  label: string;
  active: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={`rounded border px-2.5 py-1 text-xs transition-colors ${
        active
          ? 'border-(--color-accent)/60 bg-(--color-accent)/10 text-(--color-accent)'
          : 'border-(--color-line) text-(--color-muted) hover:text-(--color-ink)'
      }`}
    >
      {label}
    </button>
  );
}
