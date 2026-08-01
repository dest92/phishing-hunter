#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

/**
 * Cheap guard against committing a credential.
 *
 * Not a replacement for a real scanner — it is a fast, dependency-free check
 * that runs in CI and catches the mistakes people actually make in this repo:
 * a pasted Telegram token, a Neon connection string, a filled-in .env.
 */

const PATTERNS = [
  { name: 'Telegram bot token', re: /\b\d{8,10}:AA[\w-]{30,}\b/ },
  { name: 'Postgres/Neon URL with credentials', re: /postgres(?:ql)?:\/\/[^\s:/@]+:[^\s:/@]+@/i },
  { name: 'AWS access key id', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'Private key block', re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { name: 'GitHub token', re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/ },
  { name: 'Generic 64-hex secret assignment', re: /\b(?:SESSION_SECRET|CRON_SECRET)\s*=\s*["']?[0-9a-f]{64}\b/ },
];

/** Placeholders in .env.example must never trip the scan. */
const ALLOWED_SUBSTRINGS = [
  'user:password@host.neon.tech',
  'replace-me',
  'scrypt$16384$8$1$',
];

function trackedFiles() {
  return execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' })
    .split('\0')
    .filter(Boolean);
}

const SKIP = /^(package-lock\.json|.*\.(png|jpg|jpeg|gif|ico|svg|woff2?|pdf))$/;

let findings = 0;

for (const file of trackedFiles()) {
  if (SKIP.test(file)) continue;

  let content;
  try {
    content = readFileSync(file, 'utf8');
  } catch {
    continue; // binary or unreadable
  }

  const lines = content.split('\n');
  for (const [index, line] of lines.entries()) {
    if (ALLOWED_SUBSTRINGS.some((allowed) => line.includes(allowed))) continue;

    for (const { name, re } of PATTERNS) {
      if (re.test(line)) {
        findings += 1;
        // Report the location, never the matched value.
        process.stdout.write(`${file}:${index + 1}: possible ${name}\n`);
      }
    }
  }
}

if (findings > 0) {
  process.stdout.write(`\n${findings} potential secret(s) found. Remove them and rotate.\n`);
  process.exit(1);
}

process.stdout.write('No committed secrets detected.\n');
