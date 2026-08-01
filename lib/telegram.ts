import { publicBaseUrl, telegramConfig } from './env';
import { defang } from './format';

/**
 * Telegram alerting. Optional: with no bot token configured, every function
 * here becomes a no-op rather than an error, so the scanner still works.
 */

const TIMEOUT_MS = 8_000;

/**
 * Escape text for Telegram's HTML parse mode.
 *
 * Domain names come from Certificate Transparency, i.e. from attackers. An
 * unescaped `<` in a hostname would let them inject markup into the alert.
 */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function sendMessage(text: string): Promise<boolean> {
  const config = telegramConfig();
  if (!config) return false;

  try {
    const response = await fetch(`https://api.telegram.org/bot${config.botToken}/sendMessage`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        chat_id: config.chatId,
        text: text.slice(0, 4000),
        parse_mode: 'HTML',
        disable_web_page_preview: true,
      }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
      cache: 'no-store',
    });
    return response.ok;
  } catch {
    // Never let a failed notification fail the scan, and never log the URL —
    // it contains the bot token.
    return false;
  }
}

export type AlertDomain = { domain: string; keyword: string };

/**
 * One message per scan listing all new findings, not one message per domain —
 * a burst of 30 certificates should not produce 30 notifications.
 */
export async function sendNewDomainsAlert(domains: AlertDomain[]): Promise<boolean> {
  if (domains.length === 0) return false;

  const shown = domains.slice(0, 25);
  const lines = shown.map(
    (item) => `• <code>${escapeHtml(defang(item.domain))}</code> — ${escapeHtml(item.keyword)}`,
  );
  if (domains.length > shown.length) {
    lines.push(`… and ${domains.length - shown.length} more.`);
  }

  const baseUrl = publicBaseUrl();
  const footer = baseUrl ? `\n\n<a href="${escapeHtml(baseUrl)}">Open panel</a>` : '';

  return sendMessage(
    `🚨 <b>New suspicious domains (${domains.length})</b>\n\n${lines.join('\n')}${footer}`,
  );
}
