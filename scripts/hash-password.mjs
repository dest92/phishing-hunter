#!/usr/bin/env node
import { createInterface } from 'node:readline';

import { hashPassword } from '../lib/password.ts';

/**
 * Turn a panel password into a scrypt hash for PANEL_PASSWORD_HASH.
 *
 *   npm run hash-password
 *
 * The password is read from stdin with echo disabled, so it never lands in the
 * shell history, the process list, or a CI log. Piping also works:
 *
 *   printf '%s' 'my password' | npm run --silent hash-password
 */

function readSecret(prompt) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      let buffer = '';
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', (chunk) => {
        buffer += chunk;
      });
      process.stdin.on('end', () => resolve(buffer.replace(/\r?\n$/, '')));
      process.stdin.on('error', reject);
      return;
    }

    const rl = createInterface({ input: process.stdin, output: process.stderr, terminal: true });
    process.stderr.write(prompt);

    // Suppress echo so the password is not shown or scrolled back to.
    const onData = () => {
      process.stderr.write(`\r${' '.repeat(prompt.length + 40)}\r${prompt}`);
    };
    process.stdin.on('data', onData);

    rl.question('', (answer) => {
      process.stdin.off('data', onData);
      rl.close();
      process.stderr.write('\n');
      resolve(answer);
    });
  });
}

const password = await readSecret('Panel password (input hidden): ');

if (password.length < 12) {
  process.stderr.write('Refusing: use at least 12 characters.\n');
  process.exit(1);
}

const hash = await hashPassword(password);

process.stderr.write('\nAdd this to your environment as PANEL_PASSWORD_HASH:\n\n');
process.stdout.write(`${hash}\n`);
process.stderr.write('\nDo not commit it. Remove PANEL_PASSWORD if you had it set.\n');
