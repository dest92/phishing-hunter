import type { NextRequest } from 'next/server';

import { MAX_BULK_IDS, isDomainStatus, parseIdList, updateDomainsStatus } from '@/lib/domains';
import { enforceRateLimit, guardMutation, json, jsonError, readJsonBody } from '@/lib/http';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * Bulk status change: `PATCH /api/domains` with `{ ids: number[], status }`.
 *
 * Separate from `PATCH /api/domains/[id]` because it is a different shape of
 * operation, not a convenience wrapper — it resolves to a single statement, so
 * marking 50 domains costs one round-trip rather than fifty.
 *
 * Notes are deliberately not bulk-editable: overwriting fifty analysts' notes
 * with one string is a footgun with no good use case.
 */
export async function PATCH(request: NextRequest) {
  const denied = await guardMutation(request);
  if (denied) return denied;

  const throttled = await enforceRateLimit(
    request,
    'bulk',
    60,
    15 * 60,
    'Bulk update rate limit reached.',
  );
  if (throttled) return throttled;

  const body = await readJsonBody(request, 16 * 1024);
  if (!body) return jsonError(400, 'Invalid request body.');

  if (!isDomainStatus(body.status)) return jsonError(400, 'Unknown status.');

  const ids = parseIdList(body.ids);
  if (!ids) {
    return jsonError(400, `Provide between 1 and ${MAX_BULK_IDS} positive integer ids.`);
  }

  const updated = await updateDomainsStatus(ids, body.status);
  return json({ ok: true, domains: updated, updated: updated.length });
}
