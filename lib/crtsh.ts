/**
 * Certificate Transparency lookups via crt.sh.
 *
 * crt.sh is free and unauthenticated, and it is flaky: 502s from its nginx are
 * routine (roughly a third to a half of requests during busy periods). Every
 * failure mode here degrades to "no results for this term" rather than
 * aborting the scan — one bad keyword must not cost us the other seven.
 */

const CRTSH_ENDPOINT = 'https://crt.sh/';

/** Hard cap on a single response body; crt.sh can return many MB for a broad term. */
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

export type CrtEntry = {
  /** All names on the certificate (CN plus SANs), lowercased and de-wildcarded. */
  names: string[];
  /** When the CT log recorded the entry, ISO-8601, or null when unparseable. */
  loggedAt: string | null;
  issuer: string | null;
};

export type CrtResult =
  | { ok: true; entries: CrtEntry[] }
  | { ok: false; reason: 'http' | 'timeout' | 'parse' | 'network' };

type RawCrtRow = {
  name_value?: unknown;
  common_name?: unknown;
  entry_timestamp?: unknown;
  not_before?: unknown;
  issuer_name?: unknown;
};

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Read a response body with a size ceiling so a huge reply cannot exhaust memory. */
async function readCapped(response: Response, maxBytes: number): Promise<string | null> {
  const body = response.body;
  if (!body) return null;

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

function toIso(value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0) return null;
  // crt.sh emits naive timestamps ("2026-07-31T10:00:00"); treat them as UTC.
  const normalized = /(Z|[+-]\d{2}:?\d{2})$/.test(value) ? value : `${value}Z`;
  const date = new Date(normalized);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function toStringOrNull(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value.slice(0, 300) : null;
}

/**
 * Parse a crt.sh JSON payload.
 *
 * Exported so the failure path is directly testable: on a 502 crt.sh returns an
 * nginx HTML error page with a 200-shaped content type often enough that we
 * cannot rely on status alone. Anything that is not a JSON array yields [].
 */
export function parseCrtShPayload(payload: string | null): CrtEntry[] | null {
  if (!payload) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(payload);
  } catch {
    return null; // HTML error page, truncated body, etc.
  }
  if (!Array.isArray(parsed)) return null;

  const entries: CrtEntry[] = [];
  for (const row of parsed as RawCrtRow[]) {
    if (!row || typeof row !== 'object') continue;

    // `name_value` holds every SAN, newline-separated — this is where wildcard
    // and sibling hostnames live. `common_name` alone misses most of them.
    const rawNames = [
      ...(typeof row.name_value === 'string' ? row.name_value.split('\n') : []),
      ...(typeof row.common_name === 'string' ? [row.common_name] : []),
    ];

    const names = [
      ...new Set(
        rawNames
          .map((name) => name.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, ''))
          .filter((name) => /^[a-z0-9.-]{1,253}$/.test(name) && name.includes('.')),
      ),
    ];
    if (names.length === 0) continue;

    entries.push({
      names,
      loggedAt: toIso(row.entry_timestamp) ?? toIso(row.not_before),
      issuer: toStringOrNull(row.issuer_name),
    });
  }
  return entries;
}

export type QueryOptions = {
  timeoutMs?: number;
  retries?: number;
  /** Injectable for tests; defaults to global fetch. */
  fetchImpl?: typeof fetch;
  /** Injectable for tests, so retry backoff does not make the suite slow. */
  sleepImpl?: (ms: number) => Promise<void>;
};

/**
 * Query crt.sh for a term. Never throws.
 *
 * `term` is sent as a URL-encoded query parameter; `%` wildcards must already
 * be present in the caller's string (see buildSubstringTerm).
 */
export async function queryCrtSh(term: string, options: QueryOptions = {}): Promise<CrtResult> {
  const { timeoutMs = 12_000, retries = 3, fetchImpl = fetch, sleepImpl = sleep } = options;

  let lastReason: 'http' | 'timeout' | 'parse' | 'network' = 'network';

  for (let attempt = 0; attempt < retries; attempt += 1) {
    if (attempt > 0) {
      // 2s, 4s, 8s.
      await sleepImpl(2000 * 2 ** (attempt - 1));
    }

    const url = `${CRTSH_ENDPOINT}?q=${encodeURIComponent(term)}&output=json`;
    try {
      const response = await fetchImpl(url, {
        method: 'GET',
        headers: {
          accept: 'application/json',
          'user-agent': 'phishing-hunter (Certificate Transparency monitor)',
        },
        redirect: 'follow',
        signal: AbortSignal.timeout(timeoutMs),
        cache: 'no-store',
      });

      if (!response.ok) {
        lastReason = 'http';
        // 4xx other than rate limiting will not fix itself; stop early.
        if (response.status >= 400 && response.status < 500 && response.status !== 429) {
          return { ok: false, reason: 'http' };
        }
        continue;
      }

      const entries = parseCrtShPayload(await readCapped(response, MAX_RESPONSE_BYTES));
      if (entries === null) {
        lastReason = 'parse';
        continue;
      }
      return { ok: true, entries };
    } catch (error) {
      lastReason =
        error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError')
          ? 'timeout'
          : 'network';
    }
  }

  return { ok: false, reason: lastReason };
}

/** Layer A term: every hostname containing the brand under a watched TLD. */
export function buildSubstringTerm(keyword: string, tld: string | null): string {
  return tld ? `%${keyword}%.${tld}` : `%${keyword}%`;
}

/** Layer B term: an exact typo variant under a watched TLD. */
export function buildVariantTerm(variant: string, tld: string | null): string {
  return tld ? `%${variant}%.${tld}` : `%${variant}%`;
}
