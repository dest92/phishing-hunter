import type { NextRequest } from 'next/server';

import { ConfigError, cronSecret } from '@/lib/env';
import { json, jsonError } from '@/lib/http';
import { constantTimeEquals } from '@/lib/password';
import { runScan } from '@/lib/scan';

/** Hobby-tier ceiling on Vercel; the scanner budgets itself below this. */
export const maxDuration = 60;
export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * Scanner entry point for an external scheduler (cron-job.org, GitHub Actions,
 * systemd timer, Vercel Cron — anything that can send a header).
 *
 * Authenticated by a shared secret in a *header*. Query-string secrets are
 * deliberately unsupported: URLs end up in access logs, proxy logs, and
 * Referer headers.
 */
function isAuthorized(request: NextRequest): boolean {
  let expected: string;
  try {
    expected = cronSecret();
  } catch (error) {
    if (error instanceof ConfigError) console.error('[cron] configuration error:', error.message);
    return false;
  }

  const header = request.headers.get('x-cron-secret');
  if (header && constantTimeEquals(header, expected)) return true;

  // Some schedulers can only set Authorization. Vercel Cron uses this form too.
  const authorization = request.headers.get('authorization');
  if (authorization?.startsWith('Bearer ')) {
    return constantTimeEquals(authorization.slice(7), expected);
  }

  return false;
}

async function handle(request: NextRequest) {
  if (!isAuthorized(request)) {
    // No hint about which part was wrong.
    return jsonError(401, 'Unauthorized.');
  }

  try {
    const summary = await runScan();
    return json(summary);
  } catch (error) {
    console.error('[cron] scan failed:', error instanceof Error ? error.message : 'unknown error');
    return jsonError(500, 'Scan failed.');
  }
}

export async function GET(request: NextRequest) {
  return handle(request);
}

export async function POST(request: NextRequest) {
  return handle(request);
}
