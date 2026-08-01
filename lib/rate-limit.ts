import { getSql } from './db';

/**
 * Fixed-window rate limiting, backed by Postgres.
 *
 * In-memory counters are useless on serverless: every cold start gets a fresh
 * map, so an attacker just needs concurrency to bypass them. The database is
 * the only shared state we have, so the counter lives there.
 */

export type RateLimitResult = { allowed: boolean; remaining: number; retryAfterSeconds: number };

/**
 * Hash the identifier before it is stored.
 *
 * Buckets are keyed by client IP; hashing with the session secret means the
 * table holds no plaintext IP addresses, so a database leak is not also a
 * log of who visited.
 */
export async function hashIdentifier(secret: string, identifier: string): Promise<string> {
  const data = new TextEncoder().encode(`${secret}:${identifier}`);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, 40);
}

/**
 * Consume one unit from `bucket`. Fails open on a database error: a monitoring
 * dashboard being unreachable is worse than an unthrottled login attempt, and
 * the password check itself is still constant-time and slow (scrypt).
 */
export async function consume(
  bucket: string,
  limit: number,
  windowSeconds: number,
): Promise<RateLimitResult> {
  const sql = getSql();
  try {
    const rows = (await sql`
      INSERT INTO rate_limit (bucket, hits, window_start)
      VALUES (${bucket}::text, 1, now())
      ON CONFLICT (bucket) DO UPDATE
        SET hits = CASE
              WHEN rate_limit.window_start < now() - make_interval(secs => ${windowSeconds}::double precision)
              THEN 1
              ELSE rate_limit.hits + 1
            END,
            window_start = CASE
              WHEN rate_limit.window_start < now() - make_interval(secs => ${windowSeconds}::double precision)
              THEN now()
              ELSE rate_limit.window_start
            END
      RETURNING hits, window_start
    `) as { hits: number; window_start: string }[];

    const row = rows[0];
    if (!row) return { allowed: true, remaining: limit - 1, retryAfterSeconds: 0 };

    const hits = Number(row.hits);
    const elapsed = (Date.now() - new Date(row.window_start).getTime()) / 1000;
    return {
      allowed: hits <= limit,
      remaining: Math.max(0, limit - hits),
      retryAfterSeconds: Math.max(1, Math.ceil(windowSeconds - elapsed)),
    };
  } catch {
    return { allowed: true, remaining: limit, retryAfterSeconds: 0 };
  }
}

/** Delete stale buckets. Called opportunistically from the scan job. */
export async function pruneRateLimits(): Promise<void> {
  try {
    await getSql()`DELETE FROM rate_limit WHERE window_start < now() - interval '1 day'`;
  } catch {
    /* housekeeping only */
  }
}
