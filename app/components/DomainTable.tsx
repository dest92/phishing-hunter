'use client';

import { useRouter, useSearchParams } from 'next/navigation';
import { Fragment, useEffect, useRef, useState } from 'react';

import {
  MAX_BULK_IDS,
  SORT_KEYS,
  type DomainRow,
  type DomainStatus,
  type SortKey,
} from '@/lib/domains';
import { type InspectResult, isInspectResult } from '@/lib/inspect-types';
import { STATUS_LABELS } from '@/lib/format';

import {
  CopyButton,
  DomainAge,
  DomainName,
  ExpandButton,
  FreshDot,
  MatchBadge,
  SelectBox,
  StatusSelect,
  Timing,
  isFresh,
} from './DomainBits';
import { InspectPanel } from './InspectPanel';
import { useKeyboardTriage } from './useKeyboardTriage';

/**
 * Triage surface.
 *
 * Two layouts over one set of data and handlers: a dense table from `md` up,
 * and a card list below it. The card list is not a nicety — the alert arrives
 * on your phone, and a horizontally-scrolling table puts the status control and
 * the expand button off-screen exactly when you want them.
 */
export function DomainTable({
  initialDomains,
  statuses,
  activeStatus,
  activeSearch,
  activeSort,
  page,
  pageSize,
  serverNow,
  reporter,
}: {
  initialDomains: DomainRow[];
  statuses: DomainStatus[];
  activeStatus: DomainStatus | null;
  activeSearch: string;
  activeSort: SortKey;
  page: number;
  pageSize: number;
  /** Database clock, so relative times are pure and hydrate identically. */
  serverNow: number;
  /** Signature for generated abuse reports (ABUSE_REPORT_FROM). */
  reporter: string | null;
}) {
  const router = useRouter();
  const searchParams = useSearchParams();

  // Server data stays the source of truth; local edits are stored as overrides
  // keyed by id and layered on top. Copying the server rows into state instead
  // would silently go stale — a router.refresh() after "Scan now" re-renders the
  // server component, but useState keeps its original value, so newly detected
  // domains would never appear.
  const [overrides, setOverrides] = useState<Map<number, DomainRow>>(() => new Map());
  const rows = initialDomains.map((row) => overrides.get(row.id) ?? row);

  const [selected, setSelected] = useState<Set<number>>(() => new Set());
  const [expanded, setExpanded] = useState<number | null>(null);
  const [search, setSearch] = useState(activeSearch);
  const [busy, setBusy] = useState<number | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const now = serverNow;
  const filtered = Boolean(activeStatus) || Boolean(activeSearch);

  const applyRow = (row: DomainRow) => {
    setOverrides((current) => new Map(current).set(row.id, row));
  };

  const navigate = (updates: Record<string, string | null>) => {
    const params = new URLSearchParams(searchParams.toString());
    for (const [key, value] of Object.entries(updates)) {
      if (value === null || value === '') params.delete(key);
      else params.set(key, value);
    }
    const query = params.toString();
    router.push(query ? `/?${query}` : '/');
  };

  const patchDomain = async (
    row: DomainRow,
    patch: { status?: DomainStatus; notes?: string | null },
  ) => {
    const id = row.id;
    // Apply immediately and roll back if the server disagrees. Triage is a
    // rapid keyboard/click loop; waiting a round-trip per status change makes
    // the whole queue feel stuck.
    const previous = row;
    applyRow({
      ...row,
      ...(patch.status !== undefined ? { status: patch.status } : {}),
      ...(patch.notes !== undefined ? { notes: patch.notes } : {}),
    });

    setBusy(id);
    setError(null);
    try {
      const response = await fetch(`/api/domains/${id}`, {
        method: 'PATCH',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const data = (await response.json().catch(() => null)) as {
        domain?: DomainRow;
        error?: string;
      } | null;

      if (!response.ok || !data?.domain) {
        applyRow(previous);
        setError(data?.error ?? `Update failed (${response.status}).`);
        return;
      }
      applyRow(data.domain);
    } catch {
      applyRow(previous);
      setError('Network error while saving.');
    } finally {
      setBusy(null);
    }
  };

  const inspect = async (row: DomainRow) => {
    setBusy(row.id);
    setError(null);
    try {
      const response = await fetch('/api/inspect', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ id: row.id }),
      });
      const data = (await response.json().catch(() => null)) as {
        result?: InspectResult;
        error?: string;
      } | null;

      if (!response.ok || !data?.result) {
        setError(data?.error ?? `Inspection failed (${response.status}).`);
        return;
      }
      applyRow({ ...row, inspect_data: data.result, last_inspect: data.result.inspectedAt });
      setExpanded(row.id);
    } catch {
      setError('Network error during inspection.');
    } finally {
      setBusy(null);
    }
  };

  const toggleSelected = (id: number) => {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else if (next.size < MAX_BULK_IDS) next.add(id);
      return next;
    });
  };

  const selectedRows = rows.filter((row) => selected.has(row.id));
  const allSelected = rows.length > 0 && selectedRows.length === rows.length;

  const toggleSelectAll = () => {
    setSelected((current) =>
      current.size >= rows.length && rows.length > 0
        ? new Set()
        : new Set(rows.slice(0, MAX_BULK_IDS).map((row) => row.id)),
    );
  };

  /**
   * Apply one status to every selected row in a single request.
   *
   * Optimistic like the single-row path, and rolls the whole batch back
   * together on failure — a half-applied bulk action is worse than none.
   */
  const bulkSetStatus = async (status: DomainStatus) => {
    const targets = rows.filter((row) => selected.has(row.id));
    if (targets.length === 0) return;

    setBulkBusy(true);
    setError(null);
    for (const row of targets) applyRow({ ...row, status });

    try {
      const response = await fetch('/api/domains', {
        method: 'PATCH',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ids: targets.map((row) => row.id), status }),
      });
      const data = (await response.json().catch(() => null)) as {
        domains?: DomainRow[];
        error?: string;
      } | null;

      if (!response.ok || !data?.domains) {
        for (const row of targets) applyRow(row);
        setError(data?.error ?? `Bulk update failed (${response.status}).`);
        return;
      }
      for (const row of data.domains) applyRow(row);
      setSelected(new Set());
    } catch {
      for (const row of targets) applyRow(row);
      setError('Network error during bulk update.');
    } finally {
      setBulkBusy(false);
    }
  };

  const searchRef = useRef<HTMLInputElement>(null);

  const { cursor, setCursor, helpOpen, setHelpOpen } = useKeyboardTriage({
    count: rows.length,
    onToggle: (index) => {
      const row = rows[index];
      if (row) setExpanded((current) => (current === row.id ? null : row.id));
    },
    onSetStatus: (index, statusIndex) => {
      const row = rows[index];
      const status = statuses[statusIndex];
      if (row && status && row.status !== status) patchDomain(row, { status });
    },
    onToggleSelect: (index) => {
      const row = rows[index];
      if (row) toggleSelected(row.id);
    },
    onFocusSearch: () => searchRef.current?.focus(),
    onEscape: () => {
      setExpanded(null);
      setSelected(new Set());
    },
  });

  // Keep the keyboard cursor in view as it moves down a long page.
  useEffect(() => {
    if (cursor === null) return;
    const row = rows[cursor];
    if (!row) return;
    document.querySelector(`[data-domain-row="${row.id}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [cursor, rows]);

  const detailFor = (row: DomainRow) => (
    <InspectPanel
      row={row}
      busy={busy === row.id}
      now={now}
      reporter={reporter}
      onInspect={() => inspect(row)}
      onSaveNotes={(notes) => patchDomain(row, { notes })}
    />
  );

  const ageOf = (row: DomainRow) =>
    isInspectResult(row.inspect_data) ? row.inspect_data.signals.domainAgeDays : null;

  const cursorRow = cursor === null ? null : rows[cursor];

  return (
    <section aria-label="Detected domains">
      {/* The keyboard cursor is a purely visual accent bar, which tells a
          screen-reader user nothing. Announce it instead. */}
      <p aria-live="polite" className="sr-only">
        {cursorRow
          ? `${cursorRow.domain}, status ${STATUS_LABELS[cursorRow.status] ?? cursorRow.status}`
          : ''}
      </p>

      <Toolbar
        statuses={statuses}
        activeStatus={activeStatus}
        activeSort={activeSort}
        search={search}
        onSearchChange={setSearch}
        onNavigate={navigate}
        searchRef={searchRef}
      />

      {error ? (
        <p
          role="alert"
          className="mb-3 flex items-center justify-between gap-3 rounded border border-(--color-danger)/40 bg-(--color-danger)/10 px-3 py-2 text-xs text-(--color-danger)"
        >
          <span>{error}</span>
          <button type="button" onClick={() => setError(null)} aria-label="Dismiss error">
            ✕
          </button>
        </p>
      ) : null}

      {selectedRows.length > 0 ? (
        <BulkBar
          count={selectedRows.length}
          statuses={statuses}
          busy={bulkBusy}
          onApply={bulkSetStatus}
          onClear={() => setSelected(new Set())}
        />
      ) : null}

      {rows.length === 0 ? (
        <EmptyState
          filtered={filtered}
          onClear={() => navigate({ status: null, q: null, page: null })}
        />
      ) : (
        <>
          {/* Desktop: dense table */}
          <div className="hidden overflow-x-auto rounded border border-(--color-line) bg-(--color-panel) md:block">
            <table className="w-full min-w-[880px] border-collapse text-left">
              <caption className="sr-only">Domains detected in Certificate Transparency.</caption>
              <thead>
                <tr className="border-b border-(--color-line) text-[11px] uppercase tracking-wider text-(--color-muted)">
                  <th className="w-[3%] px-3 py-2 font-normal">
                    <SelectBox
                      checked={allSelected}
                      indeterminate={selectedRows.length > 0}
                      label="Select all domains on this page"
                      onChange={toggleSelectAll}
                    />
                  </th>
                  <SortableTh
                    label="domain"
                    sortKey="domain"
                    active={activeSort}
                    onNavigate={navigate}
                    className="w-[32%]"
                  />
                  <Th className="w-[12%]">keyword</Th>
                  <Th className="w-[9%]">match</Th>
                  <SortableTh
                    label="detected"
                    sortKey="detected"
                    active={activeSort}
                    onNavigate={navigate}
                    className="w-[9%]"
                  />
                  <Th className="w-[8%]">cert</Th>
                  <Th className="w-[10%]">age</Th>
                  <SortableTh
                    label="status"
                    sortKey="status"
                    active={activeSort}
                    onNavigate={navigate}
                    className="w-[13%]"
                  />
                  <Th className="w-[5%]">
                    <span className="sr-only">details</span>
                  </Th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row, index) => {
                  const fresh = isFresh(row, now);
                  const open = expanded === row.id;
                  const onCursor = cursor === index;

                  return (
                    <Fragment key={row.id}>
                      <tr
                        data-domain-row={row.id}
                        // Stable hook for the keyboard cursor: styling alone is
                        // awkward to assert against and easy to break silently.
                        data-cursor={onCursor ? 'true' : undefined}
                        onClick={() => setCursor(index)}
                        className={`group border-b border-(--color-line)/60 align-middle transition-colors hover:bg-(--color-panel-2) ${
                          open ? 'bg-(--color-panel-2)' : ''
                        } ${
                          onCursor
                            ? 'bg-(--color-panel-2) shadow-[inset_2px_0_0_0_var(--color-accent)]'
                            : ''
                        }`}
                      >
                        <Td>
                          <SelectBox
                            checked={selected.has(row.id)}
                            label={`Select ${row.domain}`}
                            onChange={() => toggleSelected(row.id)}
                          />
                        </Td>
                        <Td>
                          <div className="flex items-center gap-2">
                            <FreshDot fresh={fresh} />
                            <DomainName domain={row.domain} fresh={fresh} />
                            {/* Revealed on hover/focus so a resting row stays scannable. */}
                            <CopyButton
                              value={row.domain}
                              className="opacity-0 transition-opacity group-hover:opacity-100 focus:opacity-100"
                            />
                          </div>
                        </Td>
                        <Td className="text-(--color-muted)">{row.keyword}</Td>
                        <Td>
                          <MatchBadge distance={row.match_distance} />
                        </Td>
                        <Td>
                          <Timing value={row.first_seen} now={now} />
                        </Td>
                        <Td>
                          <Timing value={row.cert_issued} now={now} />
                        </Td>
                        <Td>
                          <DomainAge days={ageOf(row)} />
                        </Td>
                        <Td>
                          <StatusSelect
                            row={row}
                            statuses={statuses}
                            disabled={busy === row.id}
                            onChange={(status) => patchDomain(row, { status })}
                          />
                        </Td>
                        <Td>
                          <ExpandButton
                            open={open}
                            domain={row.domain}
                            onClick={() => setExpanded(open ? null : row.id)}
                          />
                        </Td>
                      </tr>

                      {open ? (
                        <tr className="border-b border-(--color-line)">
                          <td colSpan={9} className="bg-(--color-bg)/60 px-3 py-4">
                            {detailFor(row)}
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Mobile: cards, so status and details stay reachable without sideways scrolling */}
          <ul className="space-y-2 md:hidden">
            {rows.map((row) => {
              const fresh = isFresh(row, now);
              const open = expanded === row.id;

              return (
                <li
                  key={row.id}
                  className={`rounded border bg-(--color-panel) p-3 ${
                    fresh ? 'border-(--color-danger)/30' : 'border-(--color-line)'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex min-w-0 items-start gap-2">
                      <span className="mt-0.5">
                        <SelectBox
                          checked={selected.has(row.id)}
                          label={`Select ${row.domain}`}
                          onChange={() => toggleSelected(row.id)}
                        />
                      </span>
                      <span className="mt-1.5">
                        <FreshDot fresh={fresh} />
                      </span>
                      <div className="min-w-0">
                        <DomainName domain={row.domain} fresh={fresh} />
                        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-(--color-muted)">
                          <span>{row.keyword}</span>
                          <MatchBadge distance={row.match_distance} />
                          <span className="flex gap-1">
                            seen <Timing value={row.first_seen} now={now} /> ago
                          </span>
                          <DomainAge days={ageOf(row)} />
                        </div>
                      </div>
                    </div>
                    <ExpandButton
                      open={open}
                      domain={row.domain}
                      onClick={() => setExpanded(open ? null : row.id)}
                    />
                  </div>

                  <div className="mt-2.5 flex items-center gap-2">
                    <div className="min-w-0 flex-1">
                      <StatusSelect
                        row={row}
                        statuses={statuses}
                        disabled={busy === row.id}
                        onChange={(status) => patchDomain(row, { status })}
                      />
                    </div>
                    <CopyButton value={row.domain} />
                  </div>

                  {open ? (
                    <div className="mt-3 border-t border-(--color-line) pt-3">{detailFor(row)}</div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        </>
      )}

      <nav
        aria-label="Pagination"
        className="mt-3 flex items-center justify-between gap-3 text-xs text-(--color-muted)"
      >
        <span>
          page {page} · showing {rows.length}
        </span>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => navigate({ page: page - 1 <= 1 ? null : String(page - 1) })}
            className="rounded border border-(--color-line) px-2.5 py-1 transition-colors hover:text-(--color-ink) disabled:opacity-30"
          >
            ← prev
          </button>
          <button
            type="button"
            disabled={rows.length < pageSize}
            onClick={() => navigate({ page: String(page + 1) })}
            className="rounded border border-(--color-line) px-2.5 py-1 transition-colors hover:text-(--color-ink) disabled:opacity-30"
          >
            next →
          </button>
        </div>
      </nav>

      <p className="mt-2 hidden text-[11px] text-(--color-muted) md:block">
        press <Kbd>?</Kbd> for keyboard shortcuts
      </p>

      {helpOpen ? <ShortcutHelp statuses={statuses} onClose={() => setHelpOpen(false)} /> : null}
    </section>
  );
}

function Kbd({ children }: { children: React.ReactNode }) {
  return (
    <kbd className="rounded border border-(--color-line) bg-(--color-panel) px-1 py-0.5 text-[10px] text-(--color-ink)">
      {children}
    </kbd>
  );
}

/** Shortcut reference. Discoverability matters more than the bindings do. */
function ShortcutHelp({ statuses, onClose }: { statuses: DomainStatus[]; onClose: () => void }) {
  const rows: [string, string][] = [
    ['j / ↓', 'next domain'],
    ['k / ↑', 'previous domain'],
    ['g / G', 'first / last'],
    ['e / Enter', 'expand or collapse details'],
    ...statuses.map(
      (status, index) =>
        [String(index + 1), `mark ${STATUS_LABELS[status] ?? status}`] as [string, string],
    ),
    ['x', 'select or deselect for a bulk action'],
    ['/', 'focus the filter box'],
    ['Esc', 'clear selection, collapse details, or leave the current field'],
    ['?', 'toggle this help'],
  ];

  return (
    // A real modal, so it needs real focus management: move focus in, keep Tab
    // inside while it is open, and hand focus back on close. `aria-modal` alone
    // is a promise to assistive tech that the rest of the page is inert —
    // without the trap, that promise is false.
    <FocusTrap onClose={onClose}>
      <div
        className="w-full max-w-sm rounded-lg border border-(--color-line) bg-(--color-panel) p-5"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm text-(--color-accent)">keyboard shortcuts</h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="text-(--color-muted) hover:text-(--color-ink)"
          >
            ✕
          </button>
        </div>
        <dl className="space-y-1.5">
          {rows.map(([keys, description]) => (
            <div key={keys} className="flex items-baseline justify-between gap-4 text-xs">
              <dt className="shrink-0">
                <Kbd>{keys}</Kbd>
              </dt>
              <dd className="text-right text-(--color-muted)">{description}</dd>
            </div>
          ))}
        </dl>
      </div>
    </FocusTrap>
  );
}

/**
 * Modal shell: backdrop, focus containment, and focus restoration.
 *
 * Split out from the help dialog because focus handling is the part that is
 * easy to get subtly wrong, and it is worth having in one place if a second
 * dialog ever appears.
 */
function FocusTrap({ onClose, children }: { onClose: () => void; children: React.ReactNode }) {
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const previouslyFocused = document.activeElement as HTMLElement | null;
    const container = containerRef.current;

    const focusable = () =>
      Array.from(
        container?.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ) ?? [],
      );

    focusable()[0]?.focus();

    function onKeyDown(event: KeyboardEvent) {
      if (event.key !== 'Tab') return;
      const items = focusable();
      if (items.length === 0) return;

      const first = items[0];
      const last = items[items.length - 1];
      const active = document.activeElement;

      // Wrap around rather than letting focus escape to the page behind.
      if (event.shiftKey && (active === first || !container?.contains(active))) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && active === last) {
        event.preventDefault();
        first.focus();
      }
    }

    container?.addEventListener('keydown', onKeyDown);
    return () => {
      container?.removeEventListener('keydown', onKeyDown);
      // Hand focus back to whatever opened the dialog.
      previouslyFocused?.focus?.();
    };
  }, []);

  return (
    <div
      ref={containerRef}
      role="dialog"
      aria-modal="true"
      aria-label="Keyboard shortcuts"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
      onClick={onClose}
    >
      {children}
    </div>
  );
}

function Toolbar({
  statuses,
  activeStatus,
  activeSort,
  search,
  onSearchChange,
  onNavigate,
  searchRef,
}: {
  statuses: DomainStatus[];
  activeStatus: DomainStatus | null;
  activeSort: SortKey;
  search: string;
  onSearchChange: (value: string) => void;
  onNavigate: (updates: Record<string, string | null>) => void;
  searchRef: React.RefObject<HTMLInputElement | null>;
}) {
  return (
    <div className="mb-3 flex flex-wrap items-center gap-2">
      <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by status">
        <FilterChip
          label="all"
          active={activeStatus === null}
          onClick={() => onNavigate({ status: null, page: null })}
        />
        {statuses.map((status) => (
          <FilterChip
            key={status}
            label={STATUS_LABELS[status] ?? status}
            active={activeStatus === status}
            onClick={() => onNavigate({ status, page: null })}
          />
        ))}
      </div>

      <form
        className="ml-auto flex items-center gap-2"
        role="search"
        onSubmit={(event) => {
          event.preventDefault();
          onNavigate({ q: search || null, page: null });
        }}
      >
        {/* Sorting is a server round-trip on purpose: sorting only the rows on
            the current page would silently lie once there is more than one. */}
        <label className="sr-only" htmlFor="sort">
          Sort by
        </label>
        <select
          id="sort"
          value={activeSort}
          onChange={(event) => onNavigate({ sort: event.target.value, page: null })}
          className="rounded border border-(--color-line) bg-(--color-panel) px-2 py-1.5 text-xs text-(--color-muted) focus:border-(--color-accent) focus:outline-none"
        >
          {SORT_KEYS.map((key) => (
            <option key={key} value={key}>
              sort: {key}
            </option>
          ))}
        </select>

        <input
          ref={searchRef}
          type="search"
          value={search}
          onChange={(event) => onSearchChange(event.target.value)}
          placeholder="filter domain…"
          aria-label="Filter by domain"
          maxLength={80}
          className="w-36 rounded border border-(--color-line) bg-(--color-panel) px-2 py-1.5 text-xs focus:border-(--color-accent) focus:outline-none sm:w-48"
        />
        <button
          type="submit"
          className="rounded border border-(--color-line) px-2.5 py-1.5 text-xs text-(--color-muted) transition-colors hover:text-(--color-ink)"
        >
          filter
        </button>
      </form>
    </div>
  );
}

/**
 * Bulk action bar.
 *
 * After a scan surfaces twenty domains, most of them get the same verdict.
 * Marking them one at a time is the last tedious loop in triage.
 */
function BulkBar({
  count,
  statuses,
  busy,
  onApply,
  onClear,
}: {
  count: number;
  statuses: DomainStatus[];
  busy: boolean;
  onApply: (status: DomainStatus) => void;
  onClear: () => void;
}) {
  return (
    <div
      role="region"
      aria-label="Bulk actions"
      className="mb-3 flex flex-wrap items-center gap-2 rounded border border-(--color-accent)/40 bg-(--color-accent)/5 px-3 py-2"
    >
      <span aria-live="polite" className="text-xs text-(--color-accent)">
        {count} selected
      </span>

      <span className="text-xs text-(--color-muted)">mark as</span>
      {statuses.map((status) => (
        <button
          key={status}
          type="button"
          disabled={busy}
          onClick={() => onApply(status)}
          className="rounded border border-(--color-line) bg-(--color-panel) px-2.5 py-1 text-xs text-(--color-ink) transition-colors hover:border-(--color-accent)/60 hover:text-(--color-accent) disabled:opacity-40"
        >
          {STATUS_LABELS[status] ?? status}
        </button>
      ))}

      <button
        type="button"
        onClick={onClear}
        disabled={busy}
        className="ml-auto text-xs text-(--color-muted) transition-colors hover:text-(--color-ink) disabled:opacity-40"
      >
        clear selection
      </button>
    </div>
  );
}

function EmptyState({ filtered, onClear }: { filtered: boolean; onClear: () => void }) {
  return (
    <div className="rounded border border-dashed border-(--color-line) bg-(--color-panel)/50 px-4 py-14 text-center">
      {filtered ? (
        <>
          <p className="text-(--color-muted)">No domains match this filter.</p>
          <button
            type="button"
            onClick={onClear}
            className="mt-3 rounded border border-(--color-line) px-3 py-1.5 text-xs text-(--color-muted) transition-colors hover:text-(--color-ink)"
          >
            Clear filters
          </button>
        </>
      ) : (
        <>
          <p className="text-(--color-ink)">Nothing detected yet.</p>
          <p className="mx-auto mt-2 max-w-md text-xs leading-relaxed text-(--color-muted)">
            Matching domains appear within minutes of their TLS certificate being logged. If this
            stays empty for hours, check that your scheduler is calling{' '}
            <code className="text-(--color-ink)">/api/cron/scan</code>, or press “Scan now”.
          </p>
        </>
      )}
    </div>
  );
}

function Th({ children, className = '' }: { children?: React.ReactNode; className?: string }) {
  return <th className={`px-3 py-2 font-normal ${className}`}>{children}</th>;
}

function SortableTh({
  label,
  sortKey,
  active,
  onNavigate,
  className = '',
}: {
  label: string;
  sortKey: SortKey;
  active: SortKey;
  onNavigate: (updates: Record<string, string | null>) => void;
  className?: string;
}) {
  const isActive = active === sortKey;
  return (
    <th
      className={`px-3 py-2 font-normal ${className}`}
      aria-sort={isActive ? 'descending' : 'none'}
    >
      <button
        type="button"
        onClick={() => onNavigate({ sort: sortKey, page: null })}
        className={`uppercase tracking-wider transition-colors ${
          isActive ? 'text-(--color-accent)' : 'hover:text-(--color-ink)'
        }`}
      >
        {label}
        {isActive ? <span aria-hidden> ↓</span> : null}
      </button>
    </th>
  );
}

function Td({ children, className = '' }: { children?: React.ReactNode; className?: string }) {
  return <td className={`px-3 py-2 ${className}`}>{children}</td>;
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
          : 'border-(--color-line) text-(--color-muted) hover:border-(--color-muted)/50 hover:text-(--color-ink)'
      }`}
    >
      {label}
    </button>
  );
}
