/**
 * Centralised, validated access to configuration.
 *
 * Rules this module enforces:
 *  - Nothing operational is hardcoded: brands, TLDs and tuning all come from env.
 *  - Secrets are read lazily and never logged, echoed or returned to a client.
 *  - A missing/short secret fails loudly at call time rather than silently
 *    degrading to an insecure default.
 *
 * This file is imported by Node-runtime code only. Middleware (Edge) reads the
 * two variables it needs directly, to keep its bundle tiny.
 */

const DEFAULT_KEYWORDS = [
  'personal',
  'movistar',
  'andreani',
  'claro',
  'correoargentino',
  'oca',
  'mercadopago',
  'mercadolibre',
];

const DEFAULT_TLDS = ['top'];

function raw(name: string): string {
  return (process.env[name] ?? '').trim();
}

/** Required secret/string. Throws a message that never contains the value. */
function required(name: string, minLength = 1): string {
  const value = raw(name);
  if (!value) {
    throw new ConfigError(`Missing required environment variable ${name}.`);
  }
  if (value.length < minLength) {
    throw new ConfigError(
      `Environment variable ${name} is too short (needs at least ${minLength} characters).`,
    );
  }
  return value;
}

function int(name: string, fallback: number, min: number, max: number): number {
  const value = raw(name);
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}

function bool(name: string, fallback = false): boolean {
  const value = raw(name).toLowerCase();
  if (!value) return fallback;
  return value === '1' || value === 'true' || value === 'yes' || value === 'on';
}

function csv(name: string, fallback: string[]): string[] {
  const value = raw(name);
  if (!value) return fallback;
  const items = value
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
  return items.length > 0 ? items : fallback;
}

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

/* -------------------------------------------------------------------------- */
/* Secrets                                                                    */
/* -------------------------------------------------------------------------- */

export function databaseUrl(): string {
  return required('DATABASE_URL');
}

/** 32 chars is the floor; `npm run gen-secret` emits 64 hex chars. */
export function sessionSecret(): string {
  return required('SESSION_SECRET', 32);
}

export function cronSecret(): string {
  return required('CRON_SECRET', 16);
}

export type PanelCredential =
  { kind: 'hash'; value: string } | { kind: 'plaintext'; value: string };

/**
 * Prefer PANEL_PASSWORD_HASH. PANEL_PASSWORD stays supported because it removes
 * a setup step for people who just want the thing running, but it means the
 * plaintext lives in the hosting dashboard.
 */
export function panelCredential(): PanelCredential {
  const hash = raw('PANEL_PASSWORD_HASH');
  if (hash) return { kind: 'hash', value: hash };

  const plaintext = raw('PANEL_PASSWORD');
  if (plaintext) {
    if (plaintext.length < 12) {
      throw new ConfigError(
        'PANEL_PASSWORD must be at least 12 characters. Prefer PANEL_PASSWORD_HASH (npm run hash-password).',
      );
    }
    return { kind: 'plaintext', value: plaintext };
  }

  throw new ConfigError('Set PANEL_PASSWORD_HASH (recommended) or PANEL_PASSWORD.');
}

export type TelegramConfig = { botToken: string; chatId: string } | null;

/** Alerting is optional; absence disables it instead of breaking the scan. */
export function telegramConfig(): TelegramConfig {
  const botToken = raw('TELEGRAM_BOT_TOKEN');
  const chatId = raw('TELEGRAM_CHAT_ID');
  if (!botToken || !chatId) return null;
  return { botToken, chatId };
}

/* -------------------------------------------------------------------------- */
/* Hunting configuration                                                      */
/* -------------------------------------------------------------------------- */

export function watchKeywords(): string[] {
  // Keep only characters that are legal in a hostname label, so a keyword can
  // never smuggle syntax into a crt.sh query.
  return [...new Set(csv('WATCH_KEYWORDS', DEFAULT_KEYWORDS))]
    .map((keyword) => keyword.replace(/[^a-z0-9-]/g, ''))
    .filter((keyword) => keyword.length >= 3 && keyword.length <= 40);
}

/** Empty array means "accept every TLD". */
export function watchTlds(): string[] {
  if (raw('WATCH_TLDS') === '') return DEFAULT_TLDS;
  return csv('WATCH_TLDS', DEFAULT_TLDS)
    .map((tld) => tld.replace(/^\./, '').replace(/[^a-z0-9-]/g, ''))
    .filter(Boolean);
}

export function ignoredDomains(): string[] {
  return csv('IGNORE_DOMAINS', []);
}

export function typoMaxDistance(): number {
  return int('TYPO_MAX_DISTANCE', 2, 0, 4);
}

export function scanTuning() {
  return {
    variantsPerRun: int('SCAN_VARIANTS_PER_RUN', 8, 0, 64),
    queryDelayMs: int('SCAN_QUERY_DELAY_MS', 1500, 0, 10_000),
    queryTimeoutMs: int('SCAN_QUERY_TIMEOUT_MS', 12_000, 1000, 30_000),
    budgetMs: int('SCAN_BUDGET_MS', 45_000, 5_000, 55_000),
  };
}

/* -------------------------------------------------------------------------- */
/* Misc                                                                       */
/* -------------------------------------------------------------------------- */

export function sessionTtlSeconds(): number {
  return int('SESSION_TTL_HOURS', 168, 1, 24 * 90) * 3600;
}

/**
 * Canonical public origin, used for the Telegram deep-link and as the expected
 * Origin on state-changing requests. Returns null when unknown — callers then
 * fall back to the request's own Host header.
 */
export function publicBaseUrl(): string | null {
  const explicit = raw('PUBLIC_BASE_URL');
  if (explicit) {
    try {
      const url = new URL(explicit);
      if (url.protocol !== 'https:' && url.hostname !== 'localhost') return null;
      return url.origin;
    } catch {
      return null;
    }
  }
  const vercel = raw('VERCEL_PROJECT_PRODUCTION_URL') || raw('VERCEL_URL');
  return vercel ? `https://${vercel}` : null;
}

/**
 * Paths probed during inspection. Campaign-specific (the AR wave used
 * `<domain>/ar`), so it must be configurable rather than baked in.
 * Only literal, absolute, query-less paths are accepted.
 */
export function inspectPaths(): string[] {
  const configured = csv('INSPECT_PATHS', ['/']);
  const paths = configured
    .map((path) => (path.startsWith('/') ? path : `/${path}`))
    .filter((path) => path.length <= 64 && /^\/[a-z0-9._~/-]*$/.test(path));
  return [...new Set(paths.length > 0 ? paths : ['/'])].slice(0, 5);
}

export function ipGeo(): { endpoint: string } | null {
  if (!bool('ENABLE_IP_GEO', false)) return null;
  const endpoint = raw('IP_GEO_ENDPOINT') || 'https://ipapi.co/{ip}/json/';
  // Refuse plaintext: this call leaks who we are investigating.
  if (!endpoint.startsWith('https://') || !endpoint.includes('{ip}')) return null;
  return { endpoint };
}

/**
 * Signature block appended to generated abuse reports (team name, contact
 * address). Optional — reports are still valid without it, and it must be
 * configuration rather than a hardcoded identity so forks do not send reports
 * signed by someone else.
 */
export function abuseReportFrom(): string | null {
  const value = raw('ABUSE_REPORT_FROM');
  // Keep it to a short signature; this text is copied into outbound email.
  return value ? value.slice(0, 300) : null;
}

export function isProduction(): boolean {
  return process.env.NODE_ENV === 'production';
}
