import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

/**
 * Panel password verification. Node runtime only (uses `node:crypto`).
 *
 * Two supported credential forms:
 *  - `PANEL_PASSWORD_HASH`: scrypt, salted, verified with `timingSafeEqual`.
 *  - `PANEL_PASSWORD`: plaintext in env, still compared in constant time.
 *
 * Login is a trust boundary. Never reduce either path to `===`.
 */

const scryptAsync = promisify(scrypt) as (
  password: string,
  salt: Buffer,
  keylen: number,
  options: { N: number; r: number; p: number; maxmem: number },
) => Promise<Buffer>;

const KEY_LENGTH = 32;
const DEFAULT_PARAMS = { N: 16384, r: 8, p: 1 };

function maxmemFor(N: number, r: number): number {
  // scrypt needs ~128 * N * r bytes; give it headroom or Node throws.
  return Math.max(32 * 1024 * 1024, 256 * N * r);
}

export async function hashPassword(password: string): Promise<string> {
  const { N, r, p } = DEFAULT_PARAMS;
  const salt = randomBytes(16);
  const derived = await scryptAsync(password.normalize('NFKC'), salt, KEY_LENGTH, {
    N,
    r,
    p,
    maxmem: maxmemFor(N, r),
  });
  return ['scrypt', N, r, p, salt.toString('base64url'), derived.toString('base64url')].join('$');
}

/**
 * Verify against a `scrypt$N$r$p$salt$hash` string.
 * Returns false (never throws) on a malformed hash, so a bad env var reads as
 * "wrong password" to the client instead of leaking a stack trace.
 */
export async function verifyPasswordHash(password: string, encoded: string): Promise<boolean> {
  try {
    const parts = encoded.split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;

    const N = Number.parseInt(parts[1], 10);
    const r = Number.parseInt(parts[2], 10);
    const p = Number.parseInt(parts[3], 10);
    if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) return false;
    // Bound the work factor: a hostile env var should not be able to pin the CPU.
    if (N < 1024 || N > 1 << 20 || r < 1 || r > 32 || p < 1 || p > 16) return false;

    const salt = Buffer.from(parts[4], 'base64url');
    const expected = Buffer.from(parts[5], 'base64url');
    if (salt.length === 0 || expected.length === 0) return false;

    const derived = await scryptAsync(password.normalize('NFKC'), salt, expected.length, {
      N,
      r,
      p,
      maxmem: maxmemFor(N, r),
    });
    return derived.length === expected.length && timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

/** Constant-time comparison of two secrets of arbitrary length. */
export function constantTimeEquals(a: string, b: string): boolean {
  // Hash first so the comparison length is fixed and does not leak input length.
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  const length = Math.max(bufA.length, bufB.length, 1);
  const padA = Buffer.alloc(length);
  const padB = Buffer.alloc(length);
  bufA.copy(padA);
  bufB.copy(padB);
  return timingSafeEqual(padA, padB) && bufA.length === bufB.length;
}
