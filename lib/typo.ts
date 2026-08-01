/**
 * Typosquat generation and matching.
 *
 * The whole point of this project: attackers do not register `personal.top`,
 * they register `persoonal.top`. Searching Certificate Transparency for the
 * literal brand finds nothing, because crt.sh matches by substring and
 * "persoonal" does not contain "personal".
 *
 * Two layers:
 *  A. substring queries (`%brand%.tld`) — catches `movistar-pagos.top`.
 *  B. generated variants queried directly + Levenshtein filtering of every
 *     result — catches `persoonal.top`.
 */

const VOWELS = 'aeiou';

/** Adjacent keys on a QWERTY keyboard, for fat-finger substitutions. */
const KEYBOARD_NEIGHBOURS: Record<string, string> = {
  a: 'qws',
  b: 'vgn',
  c: 'xdv',
  d: 'sfe',
  e: 'wrd',
  f: 'dgr',
  g: 'fht',
  h: 'gjy',
  i: 'uok',
  j: 'hkn',
  k: 'jli',
  l: 'kop',
  m: 'nj',
  n: 'bmh',
  o: 'ipl',
  p: 'ol',
  q: 'wa',
  r: 'etf',
  s: 'adw',
  t: 'ryg',
  u: 'yih',
  v: 'cbf',
  w: 'qes',
  x: 'zsc',
  y: 'tuh',
  z: 'xas',
};

/** Digits and letters that render near-identically in most sans-serif fonts. */
const HOMOGLYPHS: Record<string, string[]> = {
  o: ['0'],
  i: ['1', 'l'],
  l: ['1', 'i'],
  e: ['3'],
  a: ['4'],
  s: ['5'],
  g: ['9'],
  b: ['6'],
};

function isBrandLike(value: string): boolean {
  return /^[a-z0-9-]{3,40}$/.test(value);
}

/**
 * Variants ordered cheapest-signal-first: doubled letters (the observed
 * `persoonal` pattern) lead, then omissions, then homoglyphs, then neighbour
 * key substitutions.
 *
 * Returns a deduplicated list that never contains the brand itself.
 */
export function generateVariants(brand: string): string[] {
  const normalized = brand.trim().toLowerCase();
  if (!isBrandLike(normalized)) return [];

  const doubled: string[] = [];
  const omitted: string[] = [];
  const homoglyph: string[] = [];
  const neighbour: string[] = [];

  for (let i = 0; i < normalized.length; i += 1) {
    const char = normalized[i];
    const before = normalized.slice(0, i);
    const after = normalized.slice(i + 1);

    // Doubling: persoonal, movisttar. Vowels first — they read as typos more
    // naturally and are what the observed campaigns actually used.
    const doubledVariant = `${before}${char}${char}${after}`;
    if (VOWELS.includes(char)) doubled.unshift(doubledVariant);
    else doubled.push(doubledVariant);

    // Omission: persnal.
    if (normalized.length > 4) omitted.push(`${before}${after}`);

    for (const glyph of HOMOGLYPHS[char] ?? []) {
      homoglyph.push(`${before}${glyph}${after}`);
    }

    for (const key of KEYBOARD_NEIGHBOURS[char] ?? '') {
      neighbour.push(`${before}${key}${after}`);
    }
  }

  const seen = new Set<string>([normalized]);
  const out: string[] = [];
  for (const variant of [...doubled, ...omitted, ...homoglyph, ...neighbour]) {
    if (!isBrandLike(variant) || seen.has(variant)) continue;
    seen.add(variant);
    out.push(variant);
  }
  return out;
}

/**
 * Full variant space for a keyword set, in a stable order so rotation is
 * deterministic across runs and deploys.
 */
export function allVariants(keywords: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const keyword of keywords) {
    for (const variant of generateVariants(keyword)) {
      if (seen.has(variant)) continue;
      seen.add(variant);
      out.push(variant);
    }
  }
  return out;
}

/**
 * Pick a rotating slice of the variant space.
 *
 * A full sweep of every variant does not fit in a 60s serverless function, so
 * each run probes a different window; consecutive runs cover the whole space.
 * The window index is derived from wall-clock time, which keeps it stateless
 * and correct even when runs are missed.
 */
export function rotatingSlice<T>(items: T[], size: number, now: number, periodMs: number): T[] {
  if (items.length === 0 || size <= 0) return [];
  if (size >= items.length) return [...items];

  const window = Math.floor(now / Math.max(1, periodMs));
  const start = (window * size) % items.length;
  const slice = items.slice(start, start + size);
  if (slice.length < size) {
    slice.push(...items.slice(0, size - slice.length));
  }
  return slice;
}

/**
 * Levenshtein edit distance, two-row dynamic programming.
 * Hand-rolled to keep the dependency surface of a security tool at zero.
 */
export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;

  let previous = Array.from({ length: b.length + 1 }, (_, i) => i);
  let current = new Array<number>(b.length + 1);

  for (let i = 1; i <= a.length; i += 1) {
    current[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      current[j] = Math.min(
        current[j - 1] + 1, // insertion
        previous[j] + 1, // deletion
        previous[j - 1] + cost, // substitution
      );
    }
    [previous, current] = [current, previous];
  }
  return previous[b.length];
}

export type KeywordMatch = { keyword: string; distance: number };

/**
 * Decide whether a hostname looks like an impersonation of any watched brand,
 * and which brand it is closest to.
 *
 * Checks every dot- and hyphen-separated token of the registrable part, so
 * `pagos-persoonal.top` and `persoonal.secure.top` both resolve to `personal`.
 * A direct substring hit wins over a fuzzy one.
 */
export function matchKeyword(
  domain: string,
  keywords: string[],
  maxDistance: number,
): KeywordMatch | null {
  const host = domain.toLowerCase().replace(/^\*\./, '');
  const tokens = host.split(/[.\-_]/).filter(Boolean);

  let best: KeywordMatch | null = null;

  for (const keyword of keywords) {
    if (host.includes(keyword)) return { keyword, distance: 0 };

    if (maxDistance <= 0) continue;

    for (const token of tokens) {
      // Length gap alone already exceeds the budget — skip the DP.
      if (Math.abs(token.length - keyword.length) > maxDistance) continue;
      // Very short brands generate too many false positives under edit distance.
      if (keyword.length < 5) continue;

      const distance = levenshtein(token, keyword);
      if (distance <= maxDistance && (best === null || distance < best.distance)) {
        best = { keyword, distance };
      }
    }
  }

  return best;
}
