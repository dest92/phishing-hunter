import dns from 'node:dns/promises';

import { inspectPaths, ipGeo } from './env';
import { allAddressesPublic, isBlockedAddress, normalizeHostname } from './net-guard';

/**
 * Passive reconnaissance of a suspect domain.
 *
 * Strictly read-only and non-intrusive: public DNS, public RDAP, and plain GET
 * requests to a short, operator-configured list of paths. No credentials, no
 * POST, no JS execution, no path brute-forcing, no attempt to bypass any
 * access control. See SECURITY.md.
 */

const HTTP_TIMEOUT_MS = 10_000;
const RDAP_TIMEOUT_MS = 10_000;
const GEO_TIMEOUT_MS = 5_000;
const MAX_BODY_BYTES = 64 * 1024;
const BODY_SNIPPET_CHARS = 500;

/** Go's `http.NotFound` writes exactly this. It is the fingerprint of a bare
 *  Go traffic gate serving 404 to everyone who is not the targeted victim. */
const GO_NOT_FOUND = '404 page not found';

export type DnsInfo = {
  a: string[];
  aaaa: string[];
  ns: string[];
  mx: string[];
  txt: string[];
  error?: string;
};

export type RdapInfo = {
  registeredAt: string | null;
  updatedAt: string | null;
  expiresAt: string | null;
  registrar: string | null;
  statuses: string[];
  nameservers: string[];
  error?: string;
};

export type HttpProbe = {
  url: string;
  status: number | null;
  redirectTo: string | null;
  headers: Record<string, string>;
  bodySnippet: string;
  bodyBytes: number;
  goTrafficGate: boolean;
  error?: string;
};

export type IpInfo = {
  ip: string;
  org: string | null;
  asn: string | null;
  country: string | null;
  error?: string;
};

export type InspectResult = {
  domain: string;
  inspectedAt: string;
  dns: DnsInfo;
  rdap: RdapInfo;
  http: HttpProbe[];
  ips: IpInfo[];
  signals: {
    /** Age in whole days from RDAP registration; null when unknown. */
    domainAgeDays: number | null;
    behindCloudflare: boolean;
    goTrafficGate: boolean;
    /** Free-text notes for the operator, already safe to render as text. */
    notes: string[];
  };
};

/** Response headers worth keeping. An allowlist, so we never store cookies. */
const HEADER_ALLOWLIST = [
  'server',
  'content-type',
  'content-length',
  'location',
  'cf-ray',
  'cf-cache-status',
  'x-powered-by',
  'via',
  'strict-transport-security',
  'x-served-by',
  'date',
];

/**
 * Strip control characters (including ANSI escapes and bidi overrides) so a
 * hostile response cannot corrupt logs, a terminal, or the rendered UI.
 */
function sanitizeText(value: string, maxLength: number): string {
  return value
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '·')
    .slice(0, maxLength);
}

export function detectGoTrafficGate(body: string): boolean {
  return body.trim() === GO_NOT_FOUND;
}

async function readCappedText(response: Response): Promise<{ text: string; bytes: number }> {
  const body = response.body;
  if (!body) return { text: '', bytes: 0 };

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
      if (total >= MAX_BODY_BYTES) {
        await reader.cancel();
        break;
      }
    }
  } catch {
    /* truncated read is fine — we only need a snippet */
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(Math.min(total, MAX_BODY_BYTES));
  let offset = 0;
  for (const chunk of chunks) {
    if (offset >= merged.length) break;
    const slice = chunk.subarray(0, merged.length - offset);
    merged.set(slice, offset);
    offset += slice.byteLength;
  }
  return { text: new TextDecoder('utf-8', { fatal: false }).decode(merged), bytes: total };
}

async function lookupDns(hostname: string): Promise<DnsInfo> {
  const settled = await Promise.allSettled([
    dns.resolve4(hostname),
    dns.resolve6(hostname),
    dns.resolveNs(hostname),
    dns.resolveMx(hostname),
    dns.resolveTxt(hostname),
  ]);

  const value = <T>(index: number, fallback: T): T =>
    settled[index].status === 'fulfilled'
      ? ((settled[index] as PromiseFulfilledResult<T>).value ?? fallback)
      : fallback;

  const info: DnsInfo = {
    a: value<string[]>(0, []).slice(0, 20),
    aaaa: value<string[]>(1, []).slice(0, 20),
    ns: value<string[]>(2, []).slice(0, 20),
    mx: value<{ exchange: string; priority: number }[]>(3, [])
      .slice(0, 20)
      .map((record) => `${record.priority} ${record.exchange}`),
    txt: value<string[][]>(4, [])
      .slice(0, 20)
      .map((parts) => sanitizeText(parts.join(''), 300)),
  };

  if (info.a.length === 0 && info.aaaa.length === 0) {
    info.error = 'No A/AAAA records (domain may be parked, dead, or DNS-blocked).';
  }
  return info;
}

async function lookupRdap(hostname: string): Promise<RdapInfo> {
  const empty: RdapInfo = {
    registeredAt: null,
    updatedAt: null,
    expiresAt: null,
    registrar: null,
    statuses: [],
    nameservers: [],
  };

  try {
    // rdap.org redirects to the authoritative RDAP server for the TLD.
    const response = await fetch(`https://rdap.org/domain/${encodeURIComponent(hostname)}`, {
      headers: { accept: 'application/rdap+json, application/json' },
      redirect: 'follow',
      signal: AbortSignal.timeout(RDAP_TIMEOUT_MS),
      cache: 'no-store',
    });

    if (!response.ok) {
      return { ...empty, error: `RDAP responded ${response.status}.` };
    }

    const data = (await response.json()) as {
      events?: { eventAction?: string; eventDate?: string }[];
      entities?: { roles?: string[]; vcardArray?: unknown }[];
      status?: string[];
      nameservers?: { ldhName?: string }[];
    };

    const eventDate = (action: string): string | null => {
      const event = data.events?.find(
        (candidate) => candidate.eventAction?.toLowerCase() === action,
      );
      if (!event?.eventDate) return null;
      const parsed = new Date(event.eventDate);
      return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
    };

    const registrarEntity = data.entities?.find((entity) => entity.roles?.includes('registrar'));
    let registrar: string | null = null;
    if (Array.isArray(registrarEntity?.vcardArray)) {
      const vcard = registrarEntity.vcardArray[1];
      if (Array.isArray(vcard)) {
        const fn = vcard.find(
          (entry: unknown) => Array.isArray(entry) && entry[0] === 'fn',
        ) as unknown[] | undefined;
        if (fn && typeof fn[3] === 'string') registrar = sanitizeText(fn[3], 200);
      }
    }

    return {
      registeredAt: eventDate('registration'),
      updatedAt: eventDate('last changed') ?? eventDate('last update of rdap database'),
      expiresAt: eventDate('expiration'),
      registrar,
      statuses: (data.status ?? []).slice(0, 20).map((status) => sanitizeText(status, 80)),
      nameservers: (data.nameservers ?? [])
        .slice(0, 20)
        .map((ns) => sanitizeText(ns.ldhName ?? '', 253))
        .filter(Boolean),
    };
  } catch (error) {
    return {
      ...empty,
      error: error instanceof Error ? `RDAP lookup failed (${error.name}).` : 'RDAP lookup failed.',
    };
  }
}

async function probeHttp(hostname: string, path: string): Promise<HttpProbe> {
  const url = `https://${hostname}${path}`;
  const probe: HttpProbe = {
    url,
    status: null,
    redirectTo: null,
    headers: {},
    bodySnippet: '',
    bodyBytes: 0,
    goTrafficGate: false,
  };

  try {
    const response = await fetch(url, {
      method: 'GET',
      // Manual: a redirect target could point at a private address, and we also
      // want to *see* the cloaking redirect rather than silently follow it.
      redirect: 'manual',
      signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
      cache: 'no-store',
      headers: {
        accept: 'text/html,application/xhtml+xml',
        'user-agent': 'phishing-hunter (passive abuse investigation)',
      },
    });

    probe.status = response.status;
    for (const name of HEADER_ALLOWLIST) {
      const value = response.headers.get(name);
      if (value) probe.headers[name] = sanitizeText(value, 300);
    }
    probe.redirectTo = probe.headers.location ?? null;

    const { text, bytes } = await readCappedText(response);
    probe.bodyBytes = bytes;
    probe.bodySnippet = sanitizeText(text, BODY_SNIPPET_CHARS);
    probe.goTrafficGate = detectGoTrafficGate(text);
  } catch (error) {
    probe.error =
      error instanceof Error
        ? `Request failed (${error.name}).`
        : 'Request failed.';
  }

  return probe;
}

async function lookupIpInfo(ip: string): Promise<IpInfo> {
  const geo = ipGeo();
  if (!geo) return { ip, org: null, asn: null, country: null };

  try {
    const response = await fetch(geo.endpoint.replace('{ip}', encodeURIComponent(ip)), {
      signal: AbortSignal.timeout(GEO_TIMEOUT_MS),
      cache: 'no-store',
      headers: { accept: 'application/json' },
    });
    if (!response.ok) return { ip, org: null, asn: null, country: null, error: 'Geo lookup failed.' };

    const data = (await response.json()) as Record<string, unknown>;
    const pick = (...keys: string[]): string | null => {
      for (const key of keys) {
        const value = data[key];
        if (typeof value === 'string' && value) return sanitizeText(value, 120);
      }
      return null;
    };
    return {
      ip,
      org: pick('org', 'isp', 'as_description'),
      asn: pick('asn', 'as'),
      country: pick('country', 'country_code', 'countryCode'),
    };
  } catch {
    return { ip, org: null, asn: null, country: null, error: 'Geo lookup failed.' };
  }
}

export class InspectError extends Error {}

/**
 * Run the full passive inspection. Throws InspectError with a safe, public
 * message when the target is not allowed to be contacted.
 */
export async function inspectDomain(input: string): Promise<InspectResult> {
  const check = normalizeHostname(input);
  if (!check.ok) throw new InspectError(check.reason);
  const domain = check.hostname;

  const dnsInfo = await lookupDns(domain);
  const addresses = [...dnsInfo.a, ...dnsInfo.aaaa];

  // SSRF gate: resolve first, and only reach out over HTTP when every address
  // the name currently points at is public.
  const blocked = addresses.filter((address) => isBlockedAddress(address));
  const httpAllowed = addresses.length > 0 && allAddressesPublic(addresses);

  const [rdap, httpProbes, ipInfos] = await Promise.all([
    lookupRdap(domain),
    httpAllowed
      ? Promise.all(inspectPaths().map((path) => probeHttp(domain, path)))
      : Promise.resolve<HttpProbe[]>([]),
    Promise.all(addresses.slice(0, 4).map((address) => lookupIpInfo(address))),
  ]);

  const notes: string[] = [];
  if (blocked.length > 0) {
    notes.push(
      'Domain resolves to a private or reserved address; HTTP probing was refused.',
    );
  } else if (!httpAllowed) {
    notes.push('No public address to probe over HTTP.');
  }

  let domainAgeDays: number | null = null;
  if (rdap.registeredAt) {
    const ms = Date.now() - new Date(rdap.registeredAt).getTime();
    domainAgeDays = Math.max(0, Math.floor(ms / 86_400_000));
    if (domainAgeDays <= 2) {
      notes.push(`Registered ${domainAgeDays} day(s) ago — strongest single indicator.`);
    }
  }

  const behindCloudflare =
    httpProbes.some(
      (probe) =>
        Boolean(probe.headers['cf-ray']) ||
        (probe.headers.server ?? '').toLowerCase().includes('cloudflare'),
    ) || dnsInfo.ns.some((ns) => ns.toLowerCase().includes('cloudflare'));
  if (behindCloudflare) {
    notes.push('Fronted by Cloudflare — origin IP is hidden; report abuse to Cloudflare too.');
  }

  const goTrafficGate = httpProbes.some((probe) => probe.goTrafficGate);
  if (goTrafficGate) {
    notes.push(
      'Origin returns Go’s bare "404 page not found" — a cloaking traffic gate that only serves the phishing page to targeted victims.',
    );
  }

  return {
    domain,
    inspectedAt: new Date().toISOString(),
    dns: dnsInfo,
    rdap,
    http: httpProbes,
    ips: ipInfos,
    signals: { domainAgeDays, behindCloudflare, goTrafficGate, notes },
  };
}
