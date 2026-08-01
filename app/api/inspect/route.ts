import type { NextRequest } from 'next/server';

import { sessionSecret } from '@/lib/env';
import { getDomainById, saveInspection } from '@/lib/domains';
import { clientIdentifier, guardMutation, json, jsonError, readJsonBody } from '@/lib/http';
import { InspectError, inspectDomain } from '@/lib/inspect';
import { consume, hashIdentifier } from '@/lib/rate-limit';

export const maxDuration = 30;
export const runtime = 'nodejs'; // needs node:dns
export const dynamic = 'force-dynamic';

/**
 * Passive inspection of a tracked domain.
 *
 * Takes an `id`, not a hostname. That is the important design choice here: the
 * server only ever inspects a domain it already recorded from Certificate
 * Transparency, so this endpoint cannot be used as a general-purpose fetch
 * proxy even by an authenticated user. The SSRF checks in lib/net-guard.ts are
 * the second layer, not the only one.
 */
export async function POST(request: NextRequest) {
  const denied = await guardMutation(request);
  if (denied) return denied;

  const body = await readJsonBody(request, 1024);
  const id = Number(body?.id);
  if (!Number.isInteger(id) || id <= 0) {
    return jsonError(400, 'A numeric domain id is required.');
  }

  const bucket = `inspect:${await hashIdentifier(sessionSecret(), clientIdentifier(request))}`;
  const limit = await consume(bucket, 60, 15 * 60);
  if (!limit.allowed) {
    return jsonError(429, 'Inspection rate limit reached.', {
      headers: { 'retry-after': String(limit.retryAfterSeconds) },
    });
  }

  const row = await getDomainById(id);
  if (!row) return jsonError(404, 'Domain not found.');

  try {
    const result = await inspectDomain(row.domain);
    await saveInspection(row.id, result);
    return json({ ok: true, result });
  } catch (error) {
    if (error instanceof InspectError) {
      // Safe by construction: these messages are our own static strings.
      return jsonError(422, error.message);
    }
    console.error(
      '[inspect] failed:',
      error instanceof Error ? error.message : 'unknown error',
    );
    return jsonError(500, 'Inspection failed.');
  }
}
