import type { NextRequest } from 'next/server';

import { enforceRateLimit, guardMutation, json, jsonError } from '@/lib/http';
import { runScan } from '@/lib/scan';

export const maxDuration = 60;
export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * "Scan now" from the dashboard.
 *
 * A separate route from /api/cron/scan on purpose: this one authenticates with
 * the session cookie, so the browser never needs to hold CRON_SECRET.
 */
export async function POST(request: NextRequest) {
  const denied = await guardMutation(request);
  if (denied) return denied;

  // Manual scans hammer crt.sh if someone leans on the button.
  const throttled = await enforceRateLimit(
    request,
    'scan',
    4,
    15 * 60,
    'Scan rate limit reached. Try again shortly.',
  );
  if (throttled) return throttled;

  try {
    return json(await runScan());
  } catch (error) {
    console.error('[scan] failed:', error instanceof Error ? error.message : 'unknown error');
    return jsonError(500, 'Scan failed.');
  }
}
