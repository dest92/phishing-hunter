import { neon } from '@neondatabase/serverless';

import { databaseUrl } from './env';

type SqlClient = ReturnType<typeof neon>;

let client: SqlClient | null = null;

/**
 * Neon's serverless driver speaks HTTP, so there is no pool to manage across
 * serverless invocations — one lazily-created client per process is enough.
 *
 * Always call this as a tagged template (`sql`SELECT ... WHERE x = ${value}``).
 * That form parameterises values; string-concatenating a query does not.
 */
export function getSql(): SqlClient {
  if (!client) {
    client = neon(databaseUrl());
  }
  return client;
}
