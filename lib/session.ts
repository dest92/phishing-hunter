/**
 * Stateless signed-session tokens.
 *
 * Built on the Web Crypto API only, so the exact same code runs in the Edge
 * middleware and in Node route handlers. Do not import `node:crypto` here.
 *
 * Token layout:  v1.<expiresAtSeconds>.<randomId>.<base64url HMAC-SHA256>
 * The MAC covers the expiry, so a client cannot extend its own session.
 */

export const SESSION_COOKIE = 'ph_session';

const VERSION = 'v1';
const encoder = new TextEncoder();

function base64UrlEncode(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function hmac(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(message));
  return base64UrlEncode(signature);
}

/**
 * Length-safe, branch-free string comparison.
 *
 * Comparing MACs with `===` leaks how many leading characters matched, which is
 * enough to forge a signature byte by byte given enough requests.
 */
export function timingSafeEqual(a: string, b: string): boolean {
  const length = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < length; i += 1) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function randomId(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export async function createSessionToken(secret: string, ttlSeconds: number): Promise<string> {
  const expiresAt = Math.floor(Date.now() / 1000) + ttlSeconds;
  const payload = `${VERSION}.${expiresAt}.${randomId()}`;
  return `${payload}.${await hmac(secret, payload)}`;
}

export async function verifySessionToken(
  secret: string,
  token: string | undefined | null,
): Promise<boolean> {
  if (!token || token.length > 512) return false;

  const lastDot = token.lastIndexOf('.');
  if (lastDot <= 0) return false;

  const payload = token.slice(0, lastDot);
  const signature = token.slice(lastDot + 1);

  const parts = payload.split('.');
  if (parts.length !== 3 || parts[0] !== VERSION) return false;

  // Verify the MAC before trusting any field inside the payload.
  const expected = await hmac(secret, payload);
  if (!timingSafeEqual(expected, signature)) return false;

  const expiresAt = Number.parseInt(parts[1], 10);
  if (!Number.isFinite(expiresAt)) return false;
  return expiresAt > Math.floor(Date.now() / 1000);
}

/** Cookie attributes shared by the login and logout routes. */
export function sessionCookieOptions(maxAge: number, secure: boolean) {
  return {
    httpOnly: true,
    secure,
    sameSite: 'lax' as const,
    path: '/',
    maxAge,
  };
}
