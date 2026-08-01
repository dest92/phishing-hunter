import type { InspectResult } from './inspect-types';

/**
 * Compose an abuse report from what the scanner and the inspection observed.
 *
 * A pure function with no runtime dependencies, so it renders in the browser
 * and is directly testable. Detection is only half the job — the report that
 * gets a domain suspended is the other half, and retyping the evidence by hand
 * is where the time actually goes.
 *
 * Two rules govern the output:
 *  - Only state what was observed. No conclusions the evidence does not carry,
 *    and every claim is attributable to CT, RDAP, DNS or an HTTP response.
 *  - Say plainly that the investigation was passive. Abuse desks receive plenty
 *    of reports from people who probed a host, and that muddies the complaint.
 *
 * Unlike the UI, hostnames here are NOT defanged: the recipient has to act on
 * the exact string, and a registrar's ticketing system should not have to
 * un-mangle it.
 */

export type AbuseReportInput = {
  domain: string;
  /** The brand the domain appears to impersonate. */
  keyword: string;
  /** When the scanner first saw it in Certificate Transparency. */
  firstSeen: string;
  /** CT log entry timestamp for the certificate, when known. */
  certIssued: string | null;
  inspection: InspectResult | null;
  /** Reporting party, from ABUSE_REPORT_FROM. Omitted when unset. */
  reporter?: string | null;
  now?: number;
};

function utc(value: string | null | undefined): string | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? null
    : `${date.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

export function abuseReportSubject(domain: string, keyword: string): string {
  return `Phishing / brand impersonation: ${domain} (impersonating "${keyword}")`;
}

export function buildAbuseReport(input: AbuseReportInput): string {
  const { domain, keyword, inspection } = input;
  const now = input.now ?? Date.now();

  const lines: string[] = [];
  const add = (line = '') => lines.push(line);
  // Pad to wider than the longest label so there is always a separator: an
  // exact-width pad silently produced "Impersonated brandpersonal".
  const LABEL_WIDTH = 22;
  const field = (label: string, value: string | null | undefined) => {
    if (value) add(`  ${`${label}:`.padEnd(LABEL_WIDTH)}${value}`);
  };

  add(`Subject: ${abuseReportSubject(domain, keyword)}`);
  add();
  add('Hello,');
  add();
  add(
    `We are reporting the domain ${domain}, which appears to be used for ` +
      `phishing that impersonates "${keyword}".`,
  );
  add();

  add('EVIDENCE');
  add('--------');
  field('Domain', domain);
  field('Impersonated brand', keyword);
  field('First seen in CT', utc(input.firstSeen));
  field('Certificate logged', utc(input.certIssued));

  if (inspection) {
    const { rdap, dns, signals, ips, http } = inspection;

    field('Registered', utc(rdap.registeredAt));
    if (signals.domainAgeDays !== null) {
      field(
        'Domain age',
        `${signals.domainAgeDays} day(s)${
          signals.domainAgeDays <= 2 ? ' — registered immediately before/at campaign start' : ''
        }`,
      );
    }
    field('Registrar', rdap.registrar);
    field('Nameservers', dns.ns.join(', ') || null);
    field('A records', dns.a.join(', ') || null);
    field('AAAA records', dns.aaaa.join(', ') || null);

    const networks = ips.map((ip) => [ip.ip, ip.org, ip.asn].filter(Boolean).join(' — '));
    if (networks.length > 0 && networks.some((entry) => entry.includes('—'))) {
      field('Networks', networks.join('; '));
    }

    add();
    add('OBSERVED BEHAVIOUR');
    add('------------------');

    for (const probe of http) {
      const status = probe.status === null ? 'no response' : `HTTP ${probe.status}`;
      add(`  ${probe.url} → ${status}${probe.error ? ` (${probe.error})` : ''}`);
      if (probe.goTrafficGate) {
        add('      Response body is exactly Go\'s default "404 page not found". This is a');
        add('      traffic gate: the phishing content is served only to targeted victims,');
        add('      and anything else — including automated checks — receives a 404.');
      }
    }

    if (signals.behindCloudflare) {
      add();
      add('  The domain is fronted by Cloudflare, so the origin address is not visible');
      add('  in DNS. A parallel report to the CDN may be required to reach the origin.');
    }
  } else {
    add();
    add('  (No live inspection data — the domain was identified from Certificate');
    add('   Transparency logs only.)');
  }

  add();
  add('HOW THIS WAS FOUND');
  add('------------------');
  add('  Public Certificate Transparency logs were monitored for newly issued');
  add(`  certificates whose hostnames resemble "${keyword}". This domain matched.`);
  add();
  add('  The investigation was strictly passive: public CT logs, public DNS, public');
  add('  RDAP, and unauthenticated HTTP GET requests to the site root. No credentials');
  add('  were submitted, no content was uploaded, no access control was tested or');
  add('  bypassed, and no vulnerability scanning was performed.');
  add();

  add('REQUEST');
  add('-------');
  add('  Please review this domain against your acceptable-use policy and take');
  add('  whatever action you consider appropriate. We are happy to provide further');
  add('  detail on request.');
  add();
  add(`Reported ${utc(new Date(now).toISOString())}`);
  if (input.reporter) add(input.reporter);

  return lines.join('\n');
}
