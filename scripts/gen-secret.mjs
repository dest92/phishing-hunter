#!/usr/bin/env node
import { randomBytes } from 'node:crypto';

/**
 * Print a 256-bit random secret, hex encoded.
 * Use for SESSION_SECRET and CRON_SECRET — a different value for each.
 *
 *   npm run gen-secret
 */
process.stdout.write(`${randomBytes(32).toString('hex')}\n`);
