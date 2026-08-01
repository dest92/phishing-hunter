import type { NextRequest } from 'next/server';
import { NextResponse } from 'next/server';

import { SESSION_COOKIE, verifySessionToken } from './lib/session';

/**
 * Authentication gate + per-request security headers.
 *
 * This is Next 16's `proxy.ts` convention (formerly `middleware.ts`). It runs
 * on the Edge runtime, so it uses the Web Crypto API only — importing
 * `node:crypto`, or anything that transitively does, breaks the build.
 *
 * Everything except the login routes and the cron endpoint is gated here, so a
 * new page is protected by default rather than by remembering to protect it.
 */

/** Paths reachable without a session cookie. */
const PUBLIC_PATHS = new Set(['/login', '/api/login']);

/** The cron endpoint authenticates with its own shared secret, not the cookie. */
function isCronPath(pathname: string): boolean {
  return pathname === '/api/cron/scan' || pathname.startsWith('/api/cron/');
}

function buildCsp(nonce: string, isDev: boolean): string {
  // 'strict-dynamic' lets Next's own bootstrap load its chunks while still
  // rejecting any script the browser did not get from us.
  // Dev needs 'unsafe-eval' for React Fast Refresh; production must not have it.
  const scriptSrc = [
    "'self'",
    `'nonce-${nonce}'`,
    "'strict-dynamic'",
    isDev ? "'unsafe-eval'" : '',
  ]
    .filter(Boolean)
    .join(' ');

  return [
    "default-src 'none'",
    `script-src ${scriptSrc}`,
    // Tailwind ships a static stylesheet; 'unsafe-inline' is needed only because
    // Next inlines critical CSS. No user input reaches a style attribute.
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    // The panel only ever talks to its own API.
    `connect-src 'self'${isDev ? ' ws: wss:' : ''}`,
    "form-action 'self'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "object-src 'none'",
    "manifest-src 'self'",
    isDev ? '' : 'upgrade-insecure-requests',
  ]
    .filter(Boolean)
    .join('; ');
}

function applySecurityHeaders(response: NextResponse, csp: string, nonce: string): NextResponse {
  response.headers.set('Content-Security-Policy', csp);
  response.headers.set('x-nonce', nonce);
  response.headers.set('X-Content-Type-Options', 'nosniff');
  response.headers.set('X-Frame-Options', 'DENY');
  // Suspect domain names must not leak to third parties through Referer.
  response.headers.set('Referrer-Policy', 'no-referrer');
  response.headers.set(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()',
  );
  response.headers.set('Cross-Origin-Opener-Policy', 'same-origin');
  response.headers.set('Cross-Origin-Resource-Policy', 'same-origin');
  response.headers.set('X-Robots-Tag', 'noindex, nofollow, noarchive');
  if (process.env.NODE_ENV === 'production') {
    response.headers.set(
      'Strict-Transport-Security',
      'max-age=63072000; includeSubDomains; preload',
    );
  }
  return response;
}

export default async function proxy(request: NextRequest): Promise<NextResponse> {
  const { pathname } = request.nextUrl;
  const isDev = process.env.NODE_ENV !== 'production';

  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const nonce = btoa(String.fromCharCode(...nonceBytes));
  const csp = buildCsp(nonce, isDev);

  // Next reads the nonce back off the request headers to stamp its own scripts.
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('x-nonce', nonce);
  requestHeaders.set('Content-Security-Policy', csp);

  const passThrough = () =>
    applySecurityHeaders(
      NextResponse.next({ request: { headers: requestHeaders } }),
      csp,
      nonce,
    );

  if (PUBLIC_PATHS.has(pathname) || isCronPath(pathname)) {
    return passThrough();
  }

  const secret = process.env.SESSION_SECRET ?? '';
  const authenticated =
    secret.length >= 32 &&
    (await verifySessionToken(secret, request.cookies.get(SESSION_COOKIE)?.value));

  if (authenticated) return passThrough();

  // Unauthenticated API calls get a 401, not an HTML redirect.
  if (pathname.startsWith('/api/')) {
    const response = NextResponse.json(
      { ok: false, error: 'Authentication required.' },
      { status: 401 },
    );
    response.headers.set('cache-control', 'no-store, private');
    return applySecurityHeaders(response, csp, nonce);
  }

  const loginUrl = new URL('/login', request.url);
  // Only ever remember a same-site, absolute path — never an attacker-supplied
  // absolute URL, which would turn the login page into an open redirect.
  if (pathname !== '/' && /^\/[a-zA-Z0-9/_-]{0,120}$/.test(pathname)) {
    loginUrl.searchParams.set('next', pathname);
  }
  return applySecurityHeaders(NextResponse.redirect(loginUrl), csp, nonce);
}

export const config = {
  matcher: [
    /*
     * Everything except Next's static output and public files. Keeping assets
     * out of the matcher avoids a crypto call per chunk request.
     *
     * Note: no `missing: [prefetch]` exclusion here on purpose — skipping the
     * proxy for prefetch requests would let a prefetched page bypass the gate.
     */
    '/((?!_next/static|_next/image|favicon\\.ico|icon\\.svg|apple-icon\\.png|robots\\.txt).*)',
  ],
};
