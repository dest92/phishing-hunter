import { getSql } from './db';
import type { InspectResult } from './inspect-types';

/** Data access for the `domains` and `scan_log` tables. */

export const DOMAIN_STATUSES = ['new', 'confirmed', 'false_positive', 'taken_down'] as const;
export type DomainStatus = (typeof DOMAIN_STATUSES)[number];

export function isDomainStatus(value: unknown): value is DomainStatus {
  return typeof value === 'string' && (DOMAIN_STATUSES as readonly string[]).includes(value);
}

export type DomainRow = {
  id: number;
  domain: string;
  keyword: string;
  match_distance: number;
  first_seen: string;
  cert_issued: string | null;
  status: DomainStatus;
  notes: string | null;
  last_inspect: string | null;
  /** Raw JSONB. Validate with isInspectResult() before rendering — a row
   *  written by an older version may not match the current shape. */
  inspect_data: unknown;
};

export type ScanLogRow = {
  id: number;
  ran_at: string;
  terms_ok: number;
  terms_failed: number;
  new_domains: number;
  duration_ms: number | null;
};

export const MAX_NOTES_LENGTH = 4000;

/** Sort options offered in the UI. Anything else falls back to `detected`. */
export const SORT_KEYS = ['detected', 'oldest', 'domain', 'status'] as const;
export type SortKey = (typeof SORT_KEYS)[number];

export function toSortKey(value: unknown): SortKey {
  return typeof value === 'string' && (SORT_KEYS as readonly string[]).includes(value)
    ? (value as SortKey)
    : 'detected';
}

export async function listDomains(options: {
  status?: DomainStatus | null;
  search?: string | null;
  sort?: SortKey;
  limit: number;
  offset: number;
}): Promise<DomainRow[]> {
  const sql = getSql();
  const limit = Math.min(Math.max(1, options.limit), 200);
  const offset = Math.max(0, options.offset);
  // A LIKE pattern built from user input must have its wildcards neutralised,
  // or a search for "%" would match every row.
  const search = options.search ? `%${options.search.replace(/[%_\\]/g, '\\$&')}%` : null;
  const sort = options.sort ?? 'detected';

  // The sort column is chosen by CASE on a bound parameter rather than by
  // interpolating an identifier, so no user input ever reaches the SQL text.
  // `first_seen DESC, id DESC` is always the final tiebreaker, which keeps
  // pagination stable regardless of the chosen sort.
  return (await sql`
    SELECT id, domain, keyword, match_distance, first_seen, cert_issued,
           status, notes, last_inspect, inspect_data
    FROM domains
    WHERE (${options.status ?? null}::text IS NULL OR status = ${options.status ?? null})
      AND (${search}::text IS NULL OR domain LIKE ${search})
    ORDER BY
      CASE WHEN ${sort}::text = 'domain' THEN domain END ASC NULLS LAST,
      CASE WHEN ${sort}::text = 'status' THEN status END ASC NULLS LAST,
      CASE WHEN ${sort}::text = 'oldest' THEN first_seen END ASC NULLS LAST,
      first_seen DESC, id DESC
    LIMIT ${limit}::int OFFSET ${offset}::int
  `) as DomainRow[];
}

export async function countDomainsByStatus(): Promise<Record<string, number>> {
  const rows = (await getSql()`
    SELECT status, count(*)::int AS count FROM domains GROUP BY status
  `) as { status: string; count: number }[];

  const counts: Record<string, number> = { total: 0 };
  for (const status of DOMAIN_STATUSES) counts[status] = 0;
  for (const row of rows) {
    counts[row.status] = row.count;
    counts.total += row.count;
  }
  return counts;
}

export async function countRecentDomains(hours: number): Promise<number> {
  const rows = (await getSql()`
    SELECT count(*)::int AS count
    FROM domains
    WHERE first_seen > now() - make_interval(hours => ${hours}::int)
  `) as { count: number }[];
  return rows[0]?.count ?? 0;
}

/**
 * Read the clock from the database rather than the render.
 *
 * Relative timestamps need a "now", but calling Date.now() during render is
 * impure and can desync between server and client. Sourcing it from Postgres
 * makes it just another value in the payload, and it is the same clock the
 * rows were written with.
 */
export async function getServerTime(): Promise<number> {
  const rows = (await getSql()`SELECT now() AS now`) as { now: string }[];
  const parsed = rows[0] ? Date.parse(rows[0].now) : Number.NaN;
  return Number.isNaN(parsed) ? 0 : parsed;
}

export async function getLatestScan(): Promise<ScanLogRow | null> {
  const rows = (await getSql()`
    SELECT id, ran_at, terms_ok, terms_failed, new_domains, duration_ms
    FROM scan_log ORDER BY ran_at DESC LIMIT 1
  `) as ScanLogRow[];
  return rows[0] ?? null;
}

export async function getDomainById(id: number): Promise<DomainRow | null> {
  const rows = (await getSql()`
    SELECT id, domain, keyword, match_distance, first_seen, cert_issued,
           status, notes, last_inspect, inspect_data
    FROM domains WHERE id = ${id}::int
  `) as DomainRow[];
  return rows[0] ?? null;
}

export async function updateDomain(
  id: number,
  patch: { status?: DomainStatus; notes?: string | null },
): Promise<DomainRow | null> {
  const sql = getSql();
  const notes =
    patch.notes === undefined ? undefined : (patch.notes?.slice(0, MAX_NOTES_LENGTH) ?? null);

  // Every parameter is explicitly cast: Postgres cannot infer a type for a bare
  // NULL inside COALESCE/CASE and errors out at execution time.
  const rows = (await sql`
    UPDATE domains
    SET status = COALESCE(${patch.status ?? null}::text, status),
        notes  = CASE WHEN ${notes !== undefined}::boolean
                      THEN ${notes ?? null}::text
                      ELSE notes END
    WHERE id = ${id}::int
    RETURNING id, domain, keyword, match_distance, first_seen, cert_issued,
              status, notes, last_inspect, inspect_data
  `) as DomainRow[];
  return rows[0] ?? null;
}

/** Largest bulk selection accepted in one request. */
export const MAX_BULK_IDS = 200;

/**
 * Validate a client-supplied list of domain ids.
 * Returns null when the payload is not a usable list of positive integers.
 */
export function parseIdList(value: unknown): number[] | null {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_BULK_IDS) return null;

  const ids = new Set<number>();
  for (const entry of value) {
    // Reject strings, floats, negatives and NaN rather than coercing them: a
    // silent coercion here would widen what the caller can address.
    if (typeof entry !== 'number' || !Number.isInteger(entry) || entry <= 0) return null;
    ids.add(entry);
  }
  return [...ids];
}

/**
 * Set the status of many domains in one statement.
 *
 * `= ANY($1::int[])` rather than a loop: the driver speaks HTTP, so a loop over
 * 200 selected rows is 200 network round-trips.
 */
export async function updateDomainsStatus(
  ids: number[],
  status: DomainStatus,
): Promise<DomainRow[]> {
  if (ids.length === 0) return [];

  return (await getSql()`
    UPDATE domains
    SET status = ${status}::text
    WHERE id = ANY(${ids}::int[])
    RETURNING id, domain, keyword, match_distance, first_seen, cert_issued,
              status, notes, last_inspect, inspect_data
  `) as DomainRow[];
}

export async function saveInspection(id: number, result: InspectResult): Promise<void> {
  await getSql()`
    UPDATE domains
    SET last_inspect = now(), inspect_data = ${JSON.stringify(result)}::jsonb
    WHERE id = ${id}::int
  `;
}
