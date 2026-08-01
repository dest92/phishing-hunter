#!/usr/bin/env node
import assert from 'node:assert/strict';

import { parseCrtShPayload, queryCrtSh } from '../lib/crtsh.ts';
import { detectGoTrafficGate } from '../lib/inspect.ts';
import { isBlockedAddress, normalizeHostname } from '../lib/net-guard.ts';
import { timingSafeEqual, createSessionToken, verifySessionToken } from '../lib/session.ts';
import { buildTerms, chunk, collectCandidates, isIgnored, matchesWatchedTld } from '../lib/scan.ts';
import { isInspectResult } from '../lib/inspect-types.ts';
import { MAX_BULK_IDS, parseIdList } from '../lib/domains.ts';
import { __isTypingTarget as isTypingTarget } from '../app/components/useKeyboardTriage.ts';
import { abuseReportSubject, buildAbuseReport } from '../lib/abuse-report.ts';
import { escapeHtml } from '../lib/telegram.ts';
import { defang } from '../lib/format.ts';
import {
  allVariants,
  generateVariants,
  levenshtein,
  matchKeyword,
  rotatingSlice,
} from '../lib/typo.ts';

/**
 * Dependency-free test runner.
 *
 *   npm test          (node --experimental-strip-types tests/run.mjs)
 *
 * No framework on purpose: a security tool should be auditable without first
 * auditing its test harness.
 */

let passed = 0;
const failures = [];

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    process.stdout.write(`  ok   ${name}\n`);
  } catch (error) {
    failures.push({ name, error });
    process.stdout.write(`  FAIL ${name}\n       ${error.message.split('\n')[0]}\n`);
  }
}

function section(title) {
  process.stdout.write(`\n${title}\n`);
}

/* -------------------------------------------------------------------------- */
section('typo generation and matching');

await test('generateVariants("personal") includes the real-world "persoonal"', () => {
  assert.ok(generateVariants('personal').includes('persoonal'));
});

await test('generateVariants covers doubled, omitted and homoglyph forms', () => {
  const variants = generateVariants('movistar');
  assert.ok(variants.includes('movisttar'), 'doubled consonant');
  assert.ok(variants.includes('movistr'), 'omitted letter');
  assert.ok(variants.includes('m0vistar'), 'homoglyph o -> 0');
  assert.ok(!variants.includes('movistar'), 'never yields the brand itself');
});

await test('generateVariants rejects junk input', () => {
  assert.deepEqual(generateVariants(''), []);
  assert.deepEqual(generateVariants('ab'), []);
  assert.deepEqual(generateVariants('bad domain!'), []);
});

await test('allVariants deduplicates across keywords', () => {
  const variants = allVariants(['personal', 'personal']);
  assert.equal(new Set(variants).size, variants.length);
});

await test('levenshtein("personal","persoonal") === 1', () => {
  assert.equal(levenshtein('personal', 'persoonal'), 1);
});

await test('levenshtein handles the edge cases', () => {
  assert.equal(levenshtein('', ''), 0);
  assert.equal(levenshtein('abc', ''), 3);
  assert.equal(levenshtein('', 'abc'), 3);
  assert.equal(levenshtein('kitten', 'sitting'), 3);
  assert.equal(levenshtein('andreani', 'andreanni'), 1);
});

await test('matchKeyword catches the typosquat that a substring search misses', () => {
  const keywords = ['personal', 'movistar'];
  assert.equal(matchKeyword('persoonal.top', keywords, 2)?.keyword, 'personal');
  assert.equal(matchKeyword('persoonal.top', keywords, 2)?.distance, 1);
  // Substring hits report distance 0 and win over fuzzy matches.
  assert.deepEqual(matchKeyword('movistar-pagos.top', keywords, 2), {
    keyword: 'movistar',
    distance: 0,
  });
});

await test('matchKeyword inspects every label and hyphen-separated token', () => {
  const keywords = ['andreani'];
  assert.equal(matchKeyword('pagos-andreanni.top', keywords, 2)?.keyword, 'andreani');
  assert.equal(matchKeyword('andreanni.secure.top', keywords, 2)?.keyword, 'andreani');
  assert.equal(matchKeyword('*.andreani.top', keywords, 2)?.distance, 0);
});

await test('matchKeyword does not fire on unrelated domains', () => {
  assert.equal(matchKeyword('example.com', ['personal', 'movistar'], 2), null);
  assert.equal(matchKeyword('google.com', ['oca'], 2), null, 'short brands skip fuzzy matching');
});

await test('matchKeyword respects maxDistance = 0', () => {
  assert.equal(matchKeyword('persoonal.top', ['personal'], 0), null);
});

await test('rotatingSlice sweeps the whole space across consecutive windows', () => {
  const items = Array.from({ length: 10 }, (_, i) => i);
  const period = 1000;
  const seen = new Set();
  for (let window = 0; window < 5; window += 1) {
    for (const item of rotatingSlice(items, 4, window * period, period)) seen.add(item);
  }
  assert.equal(seen.size, 10);
  assert.deepEqual(rotatingSlice(items, 20, 0, period).length, 10, 'never exceeds the input');
  assert.deepEqual(rotatingSlice([], 4, 0, period), []);
});

/* -------------------------------------------------------------------------- */
section('crt.sh parsing and failure handling');

const NGINX_502 = `<html>
<head><title>502 Bad Gateway</title></head>
<body><center><h1>502 Bad Gateway</h1></center><hr><center>nginx</center></body>
</html>`;

await test('parser returns null (not a throw) for the nginx 502 page', () => {
  assert.equal(parseCrtShPayload(NGINX_502), null);
  assert.equal(parseCrtShPayload('not json at all'), null);
  assert.equal(parseCrtShPayload(''), null);
  assert.equal(parseCrtShPayload(null), null);
  assert.equal(parseCrtShPayload('{"error":"x"}'), null, 'a JSON object is not a result array');
});

await test('parser reads every SAN from name_value and strips wildcards', () => {
  const entries = parseCrtShPayload(
    JSON.stringify([
      {
        name_value: '*.persoonal.top\npersoonal.top',
        common_name: 'persoonal.top',
        entry_timestamp: '2026-07-31T10:00:00',
        issuer_name: 'C=US, O=Test CA',
      },
    ]),
  );
  assert.equal(entries.length, 1);
  assert.deepEqual(entries[0].names, ['persoonal.top']);
  assert.equal(entries[0].loggedAt, '2026-07-31T10:00:00.000Z');
});

await test('parser drops malformed rows without losing the good ones', () => {
  const entries = parseCrtShPayload(
    JSON.stringify([null, 'nope', { name_value: 42 }, { name_value: 'good.top' }]),
  );
  assert.equal(entries.length, 1);
  assert.deepEqual(entries[0].names, ['good.top']);
});

await test('queryCrtSh gives up quietly after repeated 502s', async () => {
  let calls = 0;
  const result = await queryCrtSh('%personal%.top', {
    retries: 3,
    sleepImpl: async () => {},
    fetchImpl: async () => {
      calls += 1;
      return new Response(NGINX_502, { status: 502 });
    },
  });
  assert.equal(calls, 3);
  assert.deepEqual(result, { ok: false, reason: 'http' });
});

await test('queryCrtSh recovers when a retry succeeds', async () => {
  let calls = 0;
  const result = await queryCrtSh('%personal%.top', {
    retries: 3,
    sleepImpl: async () => {},
    fetchImpl: async () => {
      calls += 1;
      if (calls === 1) return new Response(NGINX_502, { status: 502 });
      return new Response(JSON.stringify([{ name_value: 'persoonal.top' }]), { status: 200 });
    },
  });
  assert.equal(result.ok, true);
  assert.deepEqual(result.entries[0].names, ['persoonal.top']);
});

await test('queryCrtSh treats a 200 with an HTML body as a parse failure', async () => {
  const result = await queryCrtSh('%personal%.top', {
    retries: 2,
    sleepImpl: async () => {},
    fetchImpl: async () => new Response(NGINX_502, { status: 200 }),
  });
  assert.deepEqual(result, { ok: false, reason: 'parse' });
});

await test('queryCrtSh does not retry a permanent 4xx', async () => {
  let calls = 0;
  await queryCrtSh('%x%', {
    retries: 3,
    sleepImpl: async () => {},
    fetchImpl: async () => {
      calls += 1;
      return new Response('nope', { status: 400 });
    },
  });
  assert.equal(calls, 1);
});

/* -------------------------------------------------------------------------- */
section('scan orchestration');

await test('buildTerms queries every keyword plus a rotating variant window', () => {
  const terms = buildTerms(['personal', 'movistar'], ['top'], 4, 0);
  assert.ok(terms.includes('%personal%.top'));
  assert.ok(terms.includes('%movistar%.top'));
  assert.equal(new Set(terms).size, terms.length, 'no duplicate queries');
  assert.equal(terms.length, 2 + 4);
});

await test('buildTerms with no TLD filter omits the suffix', () => {
  const terms = buildTerms(['personal'], [], 0, 0);
  assert.deepEqual(terms, ['%personal%']);
});

await test('matchesWatchedTld only accepts a real label boundary', () => {
  assert.equal(matchesWatchedTld('evil.top', ['top']), true);
  assert.equal(matchesWatchedTld('eviltop', ['top']), false);
  assert.equal(matchesWatchedTld('evil.com', ['top']), false);
  assert.equal(matchesWatchedTld('evil.com', []), true, 'empty list means all TLDs');
});

await test('isIgnored supports exact and subdomain-suffix patterns', () => {
  assert.equal(isIgnored('mine.top', ['mine.top']), true);
  assert.equal(isIgnored('a.mine.top', ['mine.top']), false);
  assert.equal(isIgnored('a.mine.top', ['.mine.top']), true);
  assert.equal(isIgnored('mine.top', ['.mine.top']), true);
  assert.equal(isIgnored('other.top', ['mine.top']), false);
});

await test('collectCandidates keeps the best match and honours filters', () => {
  const found = new Map();
  collectCandidates(
    [
      {
        names: ['persoonal.top', 'safe.com', 'ignored.top'],
        loggedAt: '2026-07-31T00:00:00.000Z',
        issuer: null,
      },
      { names: ['movistar-pagos.top'], loggedAt: null, issuer: null },
    ],
    ['personal', 'movistar'],
    ['top'],
    2,
    ['ignored.top'],
    found,
  );

  assert.deepEqual([...found.keys()].sort(), ['movistar-pagos.top', 'persoonal.top']);
  assert.equal(found.get('persoonal.top').keyword, 'personal');
  assert.equal(found.get('persoonal.top').distance, 1);
  assert.equal(found.get('movistar-pagos.top').distance, 0);
});

await test('chunk splits for batched inserts without dropping or reordering', () => {
  assert.deepEqual(chunk([1, 2, 3, 4, 5], 2), [[1, 2], [3, 4], [5]]);
  assert.deepEqual(chunk([], 2), []);
  assert.deepEqual(chunk([1, 2], 5), [[1, 2]]);
  assert.deepEqual(chunk([1, 2], 0), [[1, 2]], 'a nonsense size must not loop forever');
  const big = Array.from({ length: 450 }, (_, i) => i);
  assert.equal(chunk(big, 200).length, 3);
  assert.deepEqual(chunk(big, 200).flat(), big);
});

await test('collectCandidates stops growing at the per-run ceiling', () => {
  const found = new Map();
  const names = Array.from({ length: 1500 }, (_, i) => `personal${i}.top`);
  collectCandidates([{ names, loggedAt: null, issuer: null }], ['personal'], ['top'], 0, [], found);
  assert.equal(found.size, 1000, 'capped, so one huge cert cannot exhaust memory');
});

/* -------------------------------------------------------------------------- */
section('cloaking detection');

await test('Go traffic gate matches only Go’s exact body', () => {
  assert.equal(detectGoTrafficGate('404 page not found'), true);
  assert.equal(detectGoTrafficGate('404 page not found\n'), true, 'Go appends a newline');
  assert.equal(detectGoTrafficGate('  404 page not found  '), true);
});

await test('Go traffic gate does not fire on other 404 pages', () => {
  assert.equal(
    detectGoTrafficGate('<html><head><title>404 Not Found</title></head><body>nginx</body></html>'),
    false,
  );
  assert.equal(detectGoTrafficGate('404 page not found and then some'), false);
  assert.equal(detectGoTrafficGate(''), false);
  assert.equal(detectGoTrafficGate('Cannot GET /ar'), false, 'express 404');
});

/* -------------------------------------------------------------------------- */
section('stored inspection data');

const VALID_INSPECTION = {
  domain: 'persoonal.top',
  inspectedAt: '2026-07-31T10:00:00.000Z',
  dns: { a: [], aaaa: [], ns: [], mx: [], txt: [] },
  rdap: {
    registeredAt: null,
    updatedAt: null,
    expiresAt: null,
    registrar: null,
    statuses: [],
    nameservers: [],
  },
  http: [],
  ips: [],
  signals: { domainAgeDays: 1, behindCloudflare: true, goTrafficGate: true, notes: [] },
};

await test('a well-formed inspection is accepted', () => {
  assert.equal(isInspectResult(VALID_INSPECTION), true);
});

await test('rows from an older schema are rejected instead of crashing the render', () => {
  // Each of these would throw somewhere in InspectPanel if it were rendered.
  const noSignals = { ...VALID_INSPECTION };
  delete noSignals.signals;
  const noDns = { ...VALID_INSPECTION };
  delete noDns.dns;

  for (const bad of [
    null,
    undefined,
    'a string',
    42,
    [],
    {},
    noSignals,
    noDns,
    { ...VALID_INSPECTION, http: 'not-an-array' },
    { ...VALID_INSPECTION, signals: { ...VALID_INSPECTION.signals, notes: null } },
    { ...VALID_INSPECTION, signals: { ...VALID_INSPECTION.signals, goTrafficGate: 'yes' } },
    { ...VALID_INSPECTION, dns: { ...VALID_INSPECTION.dns, a: null } },
  ]) {
    assert.equal(isInspectResult(bad), false, `should reject ${JSON.stringify(bad)?.slice(0, 40)}`);
  }
});

/* -------------------------------------------------------------------------- */
section('bulk selection input');

await test('parseIdList accepts a clean list and de-duplicates it', () => {
  assert.deepEqual(parseIdList([3, 1, 2]), [3, 1, 2]);
  assert.deepEqual(parseIdList([5, 5, 5]), [5]);
});

await test('parseIdList rejects anything that is not a positive integer', () => {
  // Coercing these would widen what a caller can address, so they are refused
  // rather than cleaned up.
  for (const bad of [
    [],
    ['1'],
    [1, '2'],
    [1.5],
    [0],
    [-3],
    [Number.NaN],
    [Number.POSITIVE_INFINITY],
    [null],
    [undefined],
    [{}],
    [[1]],
    'nope',
    null,
    undefined,
    42,
  ]) {
    assert.equal(parseIdList(bad), null, `should reject ${JSON.stringify(bad) ?? String(bad)}`);
  }
});

await test('parseIdList caps the batch size', () => {
  const atLimit = Array.from({ length: MAX_BULK_IDS }, (_, i) => i + 1);
  assert.equal(parseIdList(atLimit)?.length, MAX_BULK_IDS);
  assert.equal(parseIdList([...atLimit, MAX_BULK_IDS + 1]), null);
});

await test('the keyboard guard fires for text fields but not for checkboxes', () => {
  // Treating every <input> as a text field silently killed navigation the
  // moment you ticked a selection checkbox.
  class FakeElement {
    constructor(tagName, type) {
      this.tagName = tagName;
      this.type = type;
      this.isContentEditable = false;
    }
  }
  // Stand-ins for the DOM classes the guard checks with `instanceof`.
  globalThis.HTMLElement = FakeElement;
  globalThis.HTMLInputElement = class FakeInput extends FakeElement {};

  const input = (type) => Object.assign(new globalThis.HTMLInputElement('INPUT', type), { type });

  assert.equal(isTypingTarget(input('text')), true);
  assert.equal(isTypingTarget(input('search')), true);
  assert.equal(isTypingTarget(input('password')), true);
  assert.equal(isTypingTarget(input('checkbox')), false, 'checkboxes must not block navigation');
  assert.equal(isTypingTarget(input('radio')), false);
  assert.equal(isTypingTarget(new FakeElement('TEXTAREA')), true);
  assert.equal(isTypingTarget(new FakeElement('SELECT')), true);
  assert.equal(isTypingTarget(new FakeElement('BUTTON')), false);
  assert.equal(isTypingTarget(null), false);
});

/* -------------------------------------------------------------------------- */
section('abuse report');

const REPORT_INPUT = {
  domain: 'persoonal.top',
  keyword: 'personal',
  firstSeen: '2026-07-31T10:00:00.000Z',
  certIssued: '2026-07-31T09:30:00.000Z',
  inspection: {
    ...VALID_INSPECTION,
    rdap: {
      ...VALID_INSPECTION.rdap,
      registeredAt: '2026-07-31T08:00:00.000Z',
      registrar: 'Example Registrar Ltd.',
    },
    dns: { ...VALID_INSPECTION.dns, a: ['104.21.44.12'], ns: ['dana.ns.cloudflare.com'] },
    http: [
      {
        url: 'https://persoonal.top/',
        status: 404,
        redirectTo: null,
        headers: {},
        bodySnippet: '404 page not found',
        bodyBytes: 19,
        goTrafficGate: true,
      },
    ],
  },
  now: Date.parse('2026-08-01T00:00:00.000Z'),
};

await test('report carries the evidence an abuse desk needs to act', () => {
  const report = buildAbuseReport(REPORT_INPUT);
  for (const expected of [
    'persoonal.top',
    'personal',
    'Example Registrar Ltd.',
    '104.21.44.12',
    'dana.ns.cloudflare.com',
    '2026-07-31 08:00:00 UTC',
    '404 page not found',
  ]) {
    assert.ok(report.includes(expected), `report should mention ${expected}`);
  }
});

await test('every evidence label is separated from its value', () => {
  // An exact-width pad once produced "Impersonated brandpersonal" in reports
  // that were about to be emailed to registrars.
  const report = buildAbuseReport(REPORT_INPUT);
  // Evidence lines only: two-space indent, a capitalised label, then a colon.
  const evidenceLine = /^ {2}([A-Z][A-Za-z ]*:)( *)(\S.*)$/;
  let checked = 0;
  for (const line of report.split('\n')) {
    const match = evidenceLine.exec(line);
    if (!match) continue;
    checked += 1;
    assert.ok(match[2].length >= 1, `no separator after label in: ${line}`);
  }
  assert.ok(checked >= 5, `expected several evidence lines, saw ${checked}`);
  assert.ok(report.includes('Impersonated brand:'));
  assert.ok(!/brand:\S/.test(report));
});

await test('report states the investigation was passive', () => {
  const report = buildAbuseReport(REPORT_INPUT);
  assert.ok(report.includes('strictly passive'));
  assert.ok(report.includes('No credentials'));
  assert.ok(/no vulnerability scanning/i.test(report));
});

await test('report uses the real hostname, not the defanged UI form', () => {
  // The recipient has to act on the exact string; defanging it would make the
  // report useless in a registrar's ticketing system.
  const report = buildAbuseReport(REPORT_INPUT);
  assert.ok(!report.includes('persoonal[.]top'));
  assert.ok(report.includes('persoonal.top'));
});

await test('report degrades gracefully with no inspection data', () => {
  const report = buildAbuseReport({ ...REPORT_INPUT, inspection: null });
  assert.ok(report.includes('persoonal.top'));
  assert.ok(report.includes('Certificate'));
  assert.ok(!report.includes('undefined'));
  assert.ok(!report.includes('null'));
});

await test('the signature is included only when configured', () => {
  const signed = buildAbuseReport({
    ...REPORT_INPUT,
    reporter: 'CERT Example <abuse@example.org>',
  });
  assert.ok(signed.includes('CERT Example <abuse@example.org>'));

  const unsigned = buildAbuseReport({ ...REPORT_INPUT, reporter: null });
  assert.ok(!unsigned.includes('abuse@example.org'));
});

await test('subject line names the domain and the impersonated brand', () => {
  const subject = abuseReportSubject('persoonal.top', 'personal');
  assert.ok(subject.includes('persoonal.top'));
  assert.ok(subject.includes('personal'));
});

/* -------------------------------------------------------------------------- */
section('SSRF guard');

await test('hostname validation rejects everything that is not a plain hostname', () => {
  assert.equal(normalizeHostname('persoonal.top').ok, true);
  assert.equal(normalizeHostname('PERSOONAL.TOP.').hostname, 'persoonal.top');

  for (const bad of [
    '',
    'localhost',
    'no-dot',
    'http://evil.top',
    'evil.top:8080',
    'user@evil.top',
    'evil.top/path',
    '127.0.0.1',
    '169.254.169.254',
    'foo.local',
    'foo.internal',
    'abc.onion',
    'xn--80ak6aa92e.com',
    'a..b.com',
    '-bad.top',
    'evil.top?x=1',
    `${'a'.repeat(300)}.top`,
    42,
    null,
  ]) {
    assert.equal(normalizeHostname(bad).ok, false, `should reject ${String(bad)}`);
  }
});

await test('private and reserved IPv4 ranges are blocked', () => {
  for (const ip of [
    '127.0.0.1',
    '0.0.0.0',
    '10.1.2.3',
    '172.16.0.1',
    '172.31.255.255',
    '192.168.1.1',
    '169.254.169.254', // cloud metadata
    '100.64.0.1',
    '198.18.0.1',
    '224.0.0.1',
    '255.255.255.255',
  ]) {
    assert.equal(isBlockedAddress(ip), true, `should block ${ip}`);
  }
});

await test('public IPv4 addresses are allowed', () => {
  for (const ip of ['1.1.1.1', '8.8.8.8', '104.21.0.1', '172.15.0.1', '172.32.0.1']) {
    assert.equal(isBlockedAddress(ip), false, `should allow ${ip}`);
  }
});

await test('IPv6 loopback, ULA, link-local and mapped-private are blocked', () => {
  for (const ip of [
    '::1',
    '::',
    'fc00::1',
    'fd12:3456::1',
    'fe80::1',
    'ff02::1',
    '::ffff:127.0.0.1', // IPv4-mapped loopback
    '::ffff:169.254.169.254',
    '2002:7f00:0001::', // 6to4 wrapping 127.0.0.1
    '64:ff9b::7f00:1', // NAT64 wrapping 127.0.0.1
    'not-an-ip',
  ]) {
    assert.equal(isBlockedAddress(ip), true, `should block ${ip}`);
  }
});

await test('public IPv6 addresses are allowed', () => {
  assert.equal(isBlockedAddress('2606:4700:4700::1111'), false);
  assert.equal(isBlockedAddress('2001:4860:4860::8888'), false);
});

/* -------------------------------------------------------------------------- */
section('session tokens');

const SECRET = 'x'.repeat(64);

await test('a freshly issued token verifies', async () => {
  const token = await createSessionToken(SECRET, 3600);
  assert.equal(await verifySessionToken(SECRET, token), true);
});

await test('a token does not verify under a different secret', async () => {
  const token = await createSessionToken(SECRET, 3600);
  assert.equal(await verifySessionToken('y'.repeat(64), token), false);
});

await test('an expired token is rejected', async () => {
  const token = await createSessionToken(SECRET, -10);
  assert.equal(await verifySessionToken(SECRET, token), false);
});

await test('the expiry is covered by the MAC and cannot be extended', async () => {
  const token = await createSessionToken(SECRET, 60);
  const [version, exp, id, signature] = token.split('.');
  const extended = [version, String(Number(exp) + 86_400), id, signature].join('.');
  assert.equal(await verifySessionToken(SECRET, extended), false);
});

await test('malformed and oversized tokens are rejected', async () => {
  for (const token of [
    '',
    'garbage',
    'v1.1.2',
    'v2.999999999.abc.def',
    'a'.repeat(600),
    undefined,
    null,
  ]) {
    assert.equal(await verifySessionToken(SECRET, token), false, `should reject ${String(token)}`);
  }
});

await test('timingSafeEqual is correct (and length-independent in shape)', () => {
  assert.equal(timingSafeEqual('abc', 'abc'), true);
  assert.equal(timingSafeEqual('abc', 'abd'), false);
  assert.equal(timingSafeEqual('abc', 'abcd'), false);
  assert.equal(timingSafeEqual('', ''), true);
});

/* -------------------------------------------------------------------------- */
section('alert rendering');

await test('attacker-controlled domains cannot inject markup into a Telegram alert', () => {
  assert.equal(escapeHtml('<b>x</b>&"'), '&lt;b&gt;x&lt;/b&gt;&amp;&quot;');
});

await test('domains are defanged before they reach a notification', () => {
  assert.equal(defang('persoonal.top'), 'persoonal[.]top');
  assert.equal(defang('a.b.c.top'), 'a[.]b[.]c[.]top');
});

/* -------------------------------------------------------------------------- */

process.stdout.write(`\n${passed} passed, ${failures.length} failed\n`);
if (failures.length > 0) {
  for (const failure of failures) {
    process.stdout.write(`\n--- ${failure.name}\n${failure.error.stack}\n`);
  }
  process.exit(1);
}
