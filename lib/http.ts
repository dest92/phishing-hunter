import { cookies } from 'next/headers';
import type { NextRequest } from 'next/server';
import { NextResponse } from 'next/server';

import { publicBaseUrl, sessionSecret } from './env';
import { consume, hashIdentifier } from './rate-limit';
import { SESSION_COOKIE, verifySessionToken } from './session';

/** Shared helpers for route handlers: JSON shape, CSRF, auth, client identity. */

export function json(body: unknown, init?: ResponseInit): NextResponse {
  const response = NextResponse.json(body, init);
  // API responses must never be cached by a CDN or the browser: they are
  // per-session and sometimes contain investigation data.
  response.headers.set('cache-control', 'no-store, private');
  return response;
}

export function jsonError(status: number, message: string, extra?: ResponseInit): NextResponse {
  return json({ ok: false, error: message }, { ...extra, status });
}

/**
 * Same-origin check for state-changing requests.
 *
 * SameSite=Lax already blocks cross-site POSTs from other origins in current
 * browsers, but it is a single control with known gaps (older clients, some
 * navigation cases). Verifying Origin is the cheap second layer.
 */
export function isSameOrigin(request: NextRequest): boolean {
  const origin = request.headers.get('origin');
  // Same-origin fetch() from our own UI always sends Origin. A missing Origin
  // on a POST is either a non-browser client or a stripped header: refuse.
  if (!origin) return false;

  let originHost: string;
  try {
    originHost = new URL(origin).host;
  } catch {
    return false;
  }

  const configured = publicBaseUrl();
  if (configured) {
    try {
      if (new URL(configured).host === originHost) return true;
    } catch {
      /* fall through to Host comparison */
    }
  }

  // Fall back to the request's own host. Accept either header rather than
  // letting a present-but-different `x-forwarded-host` mask the real `host`.
  // Set PUBLIC_BASE_URL in production so this path is never needed.
  return [request.headers.get('x-forwarded-host'), request.headers.get('host')].some(
    (host) => Boolean(host) && host === originHost,
  );
}

/** True when the caller presents a valid, unexpired session cookie. */
export async function isAuthenticated(): Promise<boolean> {
  try {
    const store = await cookies();
    return await verifySessionToken(sessionSecret(), store.get(SESSION_COOKIE)?.value);
  } catch {
    return false;
  }
}

/**
 * Best-effort client identifier for rate limiting.
 * Only trusted because Vercel (and most platforms) overwrite these headers at
 * the edge. Self-hosters behind a different proxy must ensure the same.
 */
export function clientIdentifier(request: NextRequest): string {
  const forwarded = request.headers.get('x-forwarded-for');
  if (forwarded) return forwarded.split(',')[0].trim().slice(0, 64);
  return request.headers.get('x-real-ip')?.slice(0, 64) ?? 'unknown';
}

/** Parse a JSON body with a size ceiling; returns null on anything unexpected. */
export async function readJsonBody(
  request: NextRequest,
  maxBytes = 16 * 1024,
): Promise<Record<string, unknown> | null> {
  const declared = Number(request.headers.get('content-length') ?? '0');
  if (Number.isFinite(declared) && declared > maxBytes) return null;

  try {
    const text = await request.text();
    if (text.length > maxBytes) return null;
    const parsed: unknown = JSON.parse(text);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * Guard for every authenticated, state-changing API route.
 * Returns a response to send back, or null when the request may proceed.
 */
export async function guardMutation(request: NextRequest): Promise<NextResponse | null> {
  if (!isSameOrigin(request)) return jsonError(403, 'Cross-origin request rejected.');
  if (!(await isAuthenticated())) return jsonError(401, 'Authentication required.');
  return null;
}

/**
 * Consume one unit from a per-client rate-limit bucket.
 *
 * Returns a 429 to send back, or null when the request may proceed. Callers get
 * the hashing, bucket naming and `Retry-After` handling for free, so a new
 * endpoint cannot accidentally ship without one of them.
 */
export async function enforceRateLimit(
  request: NextRequest,
  kind: string,
  limit: number,
  windowSeconds: number,
  message: string,
): Promise<NextResponse | null> {
  const bucket = `${kind}:${await hashIdentifier(sessionSecret(), clientIdentifier(request))}`;
  const result = await consume(bucket, limit, windowSeconds);
  if (result.allowed) return null;

  return jsonError(429, message, {
    headers: { 'retry-after': String(result.retryAfterSeconds) },
  });
}
