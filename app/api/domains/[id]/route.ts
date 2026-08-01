import type { NextRequest } from 'next/server';

import type { DomainStatus } from '@/lib/domains';
import { MAX_NOTES_LENGTH, isDomainStatus, updateDomain } from '@/lib/domains';
import { guardMutation, json, jsonError, readJsonBody } from '@/lib/http';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/** Update triage state for one domain: status and/or free-text notes. */
export async function PATCH(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  const denied = await guardMutation(request);
  if (denied) return denied;

  const { id: rawId } = await context.params;
  const id = Number(rawId);
  if (!Number.isInteger(id) || id <= 0) return jsonError(400, 'Invalid domain id.');

  const body = await readJsonBody(request, MAX_NOTES_LENGTH + 2048);
  if (!body) return jsonError(400, 'Invalid request body.');

  const patch: { status?: DomainStatus; notes?: string | null } = {};

  if (body.status !== undefined) {
    // Allowlist, not a cast: an arbitrary string here would hit the DB CHECK
    // constraint and surface as a 500 instead of a clean 400.
    if (!isDomainStatus(body.status)) return jsonError(400, 'Unknown status.');
    patch.status = body.status;
  }

  if (body.notes !== undefined) {
    if (body.notes !== null && typeof body.notes !== 'string') {
      return jsonError(400, 'Notes must be a string or null.');
    }
    if (typeof body.notes === 'string' && body.notes.length > MAX_NOTES_LENGTH) {
      return jsonError(400, `Notes must be at most ${MAX_NOTES_LENGTH} characters.`);
    }
    patch.notes = body.notes;
  }

  if (patch.status === undefined && patch.notes === undefined) {
    return jsonError(400, 'Nothing to update.');
  }

  const updated = await updateDomain(id, patch);
  if (!updated) return jsonError(404, 'Domain not found.');

  return json({ ok: true, domain: updated });
}
