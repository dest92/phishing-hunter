import type { NextRequest } from 'next/server';

import { ConfigError, isProduction, panelCredential, sessionSecret, sessionTtlSeconds } from '@/lib/env';
import { clientIdentifier, isSameOrigin, json, jsonError, readJsonBody } from '@/lib/http';
import { constantTimeEquals, verifyPasswordHash } from '@/lib/password';
import { consume, hashIdentifier } from '@/lib/rate-limit';
import { SESSION_COOKIE, createSessionToken, sessionCookieOptions } from '@/lib/session';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/** Attempts allowed per client, per window, before the endpoint starts refusing. */
const MAX_ATTEMPTS = 8;
const WINDOW_SECONDS = 15 * 60;

/**
 * A deliberate floor on how fast a login attempt can complete. Combined with
 * the rate limiter it makes online guessing impractical, and it flattens the
 * difference between "config error" and "wrong password" response times.
 */
const MIN_RESPONSE_MS = 250;

async function settle(startedAt: number): Promise<void> {
  const elapsed = Date.now() - startedAt;
  if (elapsed < MIN_RESPONSE_MS) {
    await new Promise((resolve) => setTimeout(resolve, MIN_RESPONSE_MS - elapsed));
  }
}

export async function POST(request: NextRequest) {
  const startedAt = Date.now();

  if (!isSameOrigin(request)) {
    return jsonError(403, 'Cross-origin request rejected.');
  }

  const body = await readJsonBody(request, 4096);
  const password = body?.password;
  if (typeof password !== 'string' || password.length === 0 || password.length > 512) {
    await settle(startedAt);
    return jsonError(400, 'Password required.');
  }

  let secret: string;
  let credential: ReturnType<typeof panelCredential>;
  try {
    secret = sessionSecret();
    credential = panelCredential();
  } catch (error) {
    // Misconfiguration is an operator problem: log it server-side, tell the
    // client nothing that would help them probe the setup.
    if (error instanceof ConfigError) console.error('[login] configuration error:', error.message);
    await settle(startedAt);
    return jsonError(500, 'Server is not configured correctly.');
  }

  const bucket = `login:${await hashIdentifier(secret, clientIdentifier(request))}`;
  const limit = await consume(bucket, MAX_ATTEMPTS, WINDOW_SECONDS);
  if (!limit.allowed) {
    await settle(startedAt);
    return jsonError(429, 'Too many attempts. Try again later.', {
      headers: { 'retry-after': String(limit.retryAfterSeconds) },
    });
  }

  const valid =
    credential.kind === 'hash'
      ? await verifyPasswordHash(password, credential.value)
      : constantTimeEquals(password, credential.value);

  await settle(startedAt);

  if (!valid) {
    return jsonError(401, 'Invalid password.');
  }

  const ttl = sessionTtlSeconds();
  const token = await createSessionToken(secret, ttl);

  const response = json({ ok: true });
  response.cookies.set(
    SESSION_COOKIE,
    token,
    // `secure` is dropped on localhost so development over plain HTTP works;
    // in production the cookie is HTTPS-only.
    sessionCookieOptions(ttl, isProduction()),
  );
  return response;
}
