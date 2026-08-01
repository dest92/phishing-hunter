/**
 * SSRF guard rails.
 *
 * The inspection endpoint takes a hostname from an authenticated user and makes
 * the server fetch it. Without these checks that is a proxy into the hosting
 * provider's private network and its metadata service. Everything here is
 * deny-by-default: anything we cannot positively classify as public is refused.
 */

const MAX_HOSTNAME_LENGTH = 253;

/** Hostname syntax: LDH labels only. Rejects userinfo, ports, paths, unicode. */
const HOSTNAME_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;

/** Suffixes that never belong to the public internet. */
const BLOCKED_SUFFIXES = [
  '.local',
  '.localhost',
  '.internal',
  '.intranet',
  '.corp',
  '.home',
  '.lan',
  '.private',
  '.test',
  '.example',
  '.invalid',
  '.onion',
];

export type HostnameCheck =
  | { ok: true; hostname: string }
  | { ok: false; reason: string };

/**
 * Validate and normalise a user-supplied hostname.
 * Must be called before the value reaches DNS, a URL, or the database.
 */
export function normalizeHostname(input: unknown): HostnameCheck {
  if (typeof input !== 'string') return { ok: false, reason: 'Hostname must be a string.' };

  const hostname = input.trim().toLowerCase().replace(/\.$/, '');

  if (hostname.length === 0 || hostname.length > MAX_HOSTNAME_LENGTH) {
    return { ok: false, reason: 'Hostname length out of range.' };
  }
  // Reject anything that is a URL, has credentials, a port, or IDN escapes.
  if (/[^a-z0-9.-]/.test(hostname)) {
    return { ok: false, reason: 'Hostname contains illegal characters.' };
  }
  if (hostname.startsWith('xn--') || hostname.includes('.xn--')) {
    // Punycode is legitimate but is also the classic homograph vector; we do not
    // want to fetch one without an explicit decision, so refuse for now.
    return { ok: false, reason: 'Punycode hostnames are not inspected.' };
  }
  if (!HOSTNAME_RE.test(hostname)) {
    return { ok: false, reason: 'Not a valid dotted hostname.' };
  }
  // An IP literal would bypass the "look up the name first" logic below.
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
    return { ok: false, reason: 'IP literals are not inspected; supply a hostname.' };
  }
  if (BLOCKED_SUFFIXES.some((suffix) => hostname.endsWith(suffix))) {
    return { ok: false, reason: 'Reserved or internal namespace.' };
  }

  return { ok: true, hostname };
}

function parseIpv4(address: string): number[] | null {
  const parts = address.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    octets.push(value);
  }
  return octets;
}

function parseIpv6(address: string): number[] | null {
  const zoneless = address.split('%')[0];
  const halves = zoneless.split('::');
  if (halves.length > 2) return null;

  const expand = (group: string): number[] | null => {
    if (group === '') return [];
    const out: number[] = [];
    const pieces = group.split(':');
    for (let i = 0; i < pieces.length; i += 1) {
      const piece = pieces[i];
      // A trailing IPv4 form (::ffff:127.0.0.1) contributes two groups.
      if (piece.includes('.')) {
        if (i !== pieces.length - 1) return null;
        const v4 = parseIpv4(piece);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
        continue;
      }
      if (!/^[0-9a-f]{1,4}$/.test(piece)) return null;
      out.push(Number.parseInt(piece, 16));
    }
    return out;
  };

  const head = expand(halves[0]);
  const tail = halves.length === 2 ? expand(halves[1]) : [];
  if (head === null || tail === null) return null;

  if (halves.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 0) return null;
    return [...head, ...new Array<number>(fill).fill(0), ...tail];
  }
  return head.length === 8 ? head : null;
}

function isPrivateIpv4(octets: number[]): boolean {
  const [a, b] = octets;
  if (a === 0) return true; // 0.0.0.0/8 "this network"
  if (a === 10) return true; // RFC1918
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local + cloud metadata (169.254.169.254)
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 192 && octets[1] === 0 && octets[2] === 0) return true; // IETF protocol assignments
  if (a === 192 && b === 0 && octets[2] === 2) return true; // TEST-NET-1
  if (a === 192 && b === 88 && octets[2] === 99) return true; // 6to4 relay anycast
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && octets[2] === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && octets[2] === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast, reserved, broadcast
  return false;
}

/**
 * True when an address must not be contacted by the server.
 * Unparseable input counts as blocked — we never fetch what we cannot classify.
 */
export function isBlockedAddress(address: string): boolean {
  const trimmed = address.trim().toLowerCase();

  const v4 = parseIpv4(trimmed);
  if (v4) return isPrivateIpv4(v4);

  const v6 = parseIpv6(trimmed);
  if (!v6) return true;

  const isZeroPrefix = v6.slice(0, 7).every((group) => group === 0);
  if (isZeroPrefix && (v6[7] === 0 || v6[7] === 1)) return true; // :: and ::1

  // IPv4-mapped/compatible (::ffff:a.b.c.d) — judge the embedded address.
  if (v6.slice(0, 5).every((group) => group === 0) && (v6[5] === 0 || v6[5] === 0xffff)) {
    const embedded = [v6[6] >> 8, v6[6] & 0xff, v6[7] >> 8, v6[7] & 0xff];
    return isPrivateIpv4(embedded);
  }
  // 6to4 (2002::/16) and NAT64 (64:ff9b::/96) also wrap an IPv4 address.
  if (v6[0] === 0x2002) {
    return isPrivateIpv4([v6[1] >> 8, v6[1] & 0xff, v6[2] >> 8, v6[2] & 0xff]);
  }
  if (v6[0] === 0x0064 && v6[1] === 0xff9b) {
    return isPrivateIpv4([v6[6] >> 8, v6[6] & 0xff, v6[7] >> 8, v6[7] & 0xff]);
  }

  if ((v6[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((v6[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((v6[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (v6[0] === 0x0100 && v6[1] === 0) return true; // 100::/64 discard-only

  return false;
}

/** Convenience wrapper: every address must be public for the fetch to proceed. */
export function allAddressesPublic(addresses: string[]): boolean {
  return addresses.length > 0 && addresses.every((address) => !isBlockedAddress(address));
}
