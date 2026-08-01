import {
  buildSubstringTerm,
  buildVariantTerm,
  queryCrtSh,
  type CrtEntry,
} from './crtsh';
import { getSql } from './db';
import {
  ignoredDomains,
  scanTuning,
  typoMaxDistance,
  watchKeywords,
  watchTlds,
} from './env';
import { pruneRateLimits } from './rate-limit';
import { sendNewDomainsAlert } from './telegram';
import { allVariants, matchKeyword, rotatingSlice } from './typo';

/**
 * One scan pass over Certificate Transparency.
 *
 * Design constraints:
 *  - Must finish inside a 60s serverless function, so the term list is capped
 *    and the loop stops queueing work once the time budget is spent.
 *  - A single failing term must never abort the run (crt.sh 502s constantly).
 *  - Alerting failures must never abort the run either.
 */

/** Rotation period: how long one variant window stays selected. */
const ROTATION_PERIOD_MS = 15 * 60 * 1000;

/**
 * Ceiling on candidates carried out of one run. A single certificate can carry
 * hundreds of SANs, so without a cap a wildcard-heavy result set could balloon
 * memory and the insert. Anything beyond this is picked up next run.
 */
const MAX_CANDIDATES = 1000;

/** Rows per INSERT statement. Keeps any single query well under Neon's limits. */
const INSERT_CHUNK_SIZE = 200;

export type ScanSummary = {
  ok: true;
  termsQueried: number;
  termsOk: number;
  termsFailed: number;
  candidates: number;
  newDomains: string[];
  alerted: boolean;
  durationMs: number;
  truncated: boolean;
};

type Candidate = { domain: string; keyword: string; distance: number; certIssued: string | null };

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** `example.com` matches "example.com"; `.example.com` matches any subdomain. */
export function isIgnored(domain: string, patterns: string[]): boolean {
  return patterns.some((pattern) =>
    pattern.startsWith('.') ? domain.endsWith(pattern) || domain === pattern.slice(1) : domain === pattern,
  );
}

export function matchesWatchedTld(domain: string, tlds: string[]): boolean {
  if (tlds.length === 0) return true;
  return tlds.some((tld) => domain.endsWith(`.${tld}`));
}

/** Build the term list for this run: every keyword, plus a rotating variant window. */
export function buildTerms(
  keywords: string[],
  tlds: string[],
  variantsPerRun: number,
  now: number,
): string[] {
  const suffixes: (string | null)[] = tlds.length > 0 ? tlds : [null];
  const terms: string[] = [];

  for (const keyword of keywords) {
    for (const tld of suffixes) terms.push(buildSubstringTerm(keyword, tld));
  }

  // The full variant space is far too large for one 60s run, so each run probes
  // a different slice; consecutive runs sweep the whole space.
  const variants = rotatingSlice(allVariants(keywords), variantsPerRun, now, ROTATION_PERIOD_MS);
  for (const variant of variants) {
    for (const tld of suffixes) terms.push(buildVariantTerm(variant, tld));
  }

  return [...new Set(terms)];
}

/** Turn raw CT entries into scored candidates against the watched keywords. */
export function collectCandidates(
  entries: CrtEntry[],
  keywords: string[],
  tlds: string[],
  maxDistance: number,
  ignore: string[],
  into: Map<string, Candidate>,
): void {
  for (const entry of entries) {
    for (const name of entry.names) {
      // Stop growing once the run's ceiling is reached; the rest is next run's.
      if (into.size >= MAX_CANDIDATES && !into.has(name)) return;
      if (!matchesWatchedTld(name, tlds)) continue;
      if (isIgnored(name, ignore)) continue;

      const match = matchKeyword(name, keywords, maxDistance);
      if (!match) continue;

      const existing = into.get(name);
      if (existing && existing.distance <= match.distance) continue;
      into.set(name, {
        domain: name,
        keyword: match.keyword,
        distance: match.distance,
        certIssued: entry.loggedAt,
      });
    }
  }
}

export async function runScan(): Promise<ScanSummary> {
  const startedAt = Date.now();
  const keywords = watchKeywords();
  const tlds = watchTlds();
  const ignore = ignoredDomains();
  const maxDistance = typoMaxDistance();
  const tuning = scanTuning();

  const terms = buildTerms(keywords, tlds, tuning.variantsPerRun, startedAt);
  const candidates = new Map<string, Candidate>();

  let termsOk = 0;
  let termsFailed = 0;
  let queried = 0;
  let truncated = false;

  for (const term of terms) {
    if (Date.now() - startedAt > tuning.budgetMs) {
      truncated = true;
      break;
    }
    if (queried > 0 && tuning.queryDelayMs > 0) await sleep(tuning.queryDelayMs);

    queried += 1;
    const result = await queryCrtSh(term, {
      timeoutMs: tuning.queryTimeoutMs,
      // Backoff eats the time budget fast; a term that fails now is retried by
      // the next scheduled run anyway.
      retries: 2,
    });

    if (!result.ok) {
      // Deliberately silent: crt.sh flakiness is normal and must not page anyone.
      // The counter in scan_log is how you see scanner health.
      termsFailed += 1;
      continue;
    }

    termsOk += 1;
    collectCandidates(result.entries, keywords, tlds, maxDistance, ignore, candidates);
  }

  const newDomains = await persistCandidates([...candidates.values()]);

  let alerted = false;
  if (newDomains.length > 0) {
    alerted = await sendNewDomainsAlert(
      newDomains.map((row) => ({ domain: row.domain, keyword: row.keyword })),
    );
  }

  const durationMs = Date.now() - startedAt;
  await recordScan({ termsOk, termsFailed, newDomains: newDomains.length, durationMs });
  await pruneRateLimits();

  return {
    ok: true,
    termsQueried: queried,
    termsOk,
    termsFailed,
    candidates: candidates.size,
    newDomains: newDomains.map((row) => row.domain),
    alerted,
    durationMs,
    truncated,
  };
}

/** Split a list into fixed-size chunks, preserving order. */
export function chunk<T>(items: T[], size: number): T[][] {
  if (size <= 0) return [items];
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) chunks.push(items.slice(i, i + size));
  return chunks;
}

/**
 * Insert candidates, returning only the rows that did not already exist.
 *
 * `ON CONFLICT DO NOTHING ... RETURNING` is what makes "new" mean new, with no
 * read-then-write race between concurrent scans.
 *
 * Written as a set-based `unnest` insert rather than a statement per candidate:
 * Neon's driver speaks HTTP, so a row-at-a-time loop is one network round-trip
 * per row. A broad keyword can easily match hundreds of hostnames, which would
 * spend the entire function budget on round-trips after the scan itself already
 * finished. One statement per chunk keeps that to a handful.
 */
async function persistCandidates(
  candidates: Candidate[],
): Promise<{ domain: string; keyword: string }[]> {
  if (candidates.length === 0) return [];
  const sql = getSql();
  const inserted: { domain: string; keyword: string }[] = [];

  for (const batch of chunk(candidates.slice(0, MAX_CANDIDATES), INSERT_CHUNK_SIZE)) {
    try {
      const rows = (await sql`
        INSERT INTO domains (domain, keyword, match_distance, cert_issued)
        SELECT * FROM unnest(
          ${batch.map((c) => c.domain)}::text[],
          ${batch.map((c) => c.keyword)}::text[],
          ${batch.map((c) => c.distance)}::smallint[],
          ${batch.map((c) => c.certIssued)}::timestamptz[]
        )
        ON CONFLICT (domain) DO NOTHING
        RETURNING domain, keyword
      `) as { domain: string; keyword: string }[];
      inserted.push(...rows);
    } catch (error) {
      // One bad chunk must not lose the others. Log the shape, never the data —
      // candidate hostnames are attacker-controlled.
      console.error(
        `[scan] failed to persist a batch of ${batch.length}:`,
        error instanceof Error ? error.message : 'unknown error',
      );
    }
  }
  return inserted;
}

async function recordScan(entry: {
  termsOk: number;
  termsFailed: number;
  newDomains: number;
  durationMs: number;
}): Promise<void> {
  try {
    await getSql()`
      INSERT INTO scan_log (terms_ok, terms_failed, new_domains, duration_ms)
      VALUES (${entry.termsOk}::int, ${entry.termsFailed}::int,
              ${entry.newDomains}::int, ${entry.durationMs}::int)
    `;
  } catch {
    /* the scan itself succeeded; losing the log line is not fatal */
  }
}
