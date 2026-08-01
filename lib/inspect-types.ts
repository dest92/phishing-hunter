/**
 * Shapes for inspection results, plus a runtime guard.
 *
 * Split out from `lib/inspect.ts` deliberately: that module imports `node:dns`,
 * so client components can only take *types* from it. This file has no runtime
 * dependencies, so both the server and the browser can use the guard below.
 */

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

export type InspectSignals = {
  /** Age in whole days from RDAP registration; null when unknown. */
  domainAgeDays: number | null;
  behindCloudflare: boolean;
  goTrafficGate: boolean;
  /** Free-text notes for the operator, already safe to render as text. */
  notes: string[];
};

export type InspectResult = {
  domain: string;
  inspectedAt: string;
  dns: DnsInfo;
  rdap: RdapInfo;
  http: HttpProbe[];
  ips: IpInfo[];
  signals: InspectSignals;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Validate a value read back from the `inspect_data` JSONB column.
 *
 * The database holds whatever shape the code wrote at the time, so a row
 * written by an older version can be missing fields this version renders.
 * Without this check a single legacy row would throw during render and take the
 * whole dashboard down. Anything unrecognised is treated as "not inspected yet".
 */
export function isInspectResult(value: unknown): value is InspectResult {
  if (!isRecord(value)) return false;
  if (typeof value.domain !== 'string' || typeof value.inspectedAt !== 'string') return false;

  const { dns, rdap, http, ips, signals } = value;
  if (!isRecord(dns) || !isRecord(rdap) || !isRecord(signals)) return false;
  if (!Array.isArray(http) || !Array.isArray(ips)) return false;

  return (
    Array.isArray(dns.a) &&
    Array.isArray(dns.aaaa) &&
    Array.isArray(dns.ns) &&
    Array.isArray(dns.mx) &&
    Array.isArray(dns.txt) &&
    Array.isArray(signals.notes) &&
    typeof signals.behindCloudflare === 'boolean' &&
    typeof signals.goTrafficGate === 'boolean'
  );
}
