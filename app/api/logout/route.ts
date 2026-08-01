import type { NextRequest } from 'next/server';

import { isProduction } from '@/lib/env';
import { isSameOrigin, json, jsonError } from '@/lib/http';
import { SESSION_COOKIE, sessionCookieOptions } from '@/lib/session';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  // Logout is state-changing, so it gets the same CSRF check as everything else:
  // forcing a logout is a nuisance attack, but it is still an attack.
  if (!isSameOrigin(request)) return jsonError(403, 'Cross-origin request rejected.');

  const response = json({ ok: true });
  response.cookies.set(SESSION_COOKIE, '', sessionCookieOptions(0, isProduction()));
  return response;
}
