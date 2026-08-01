import {
  DOMAIN_STATUSES,
  countDomainsByStatus,
  countRecentDomains,
  getLatestScan,
  getServerTime,
  isDomainStatus,
  listDomains,
  toSortKey,
} from '@/lib/domains';
import { abuseReportFrom, watchKeywords, watchTlds } from '@/lib/env';

import { DomainTable } from './components/DomainTable';
import { Header } from './components/Header';

/** The dashboard is always live data — never prerender or cache it. */
export const dynamic = 'force-dynamic';

const PAGE_SIZE = 100;

export default async function DashboardPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = await searchParams;

  const statusParam = typeof params.status === 'string' ? params.status : '';
  const status = isDomainStatus(statusParam) ? statusParam : null;

  const searchParam = typeof params.q === 'string' ? params.q : '';
  // Constrain the search term to hostname characters before it reaches SQL.
  const search =
    searchParam
      .toLowerCase()
      .replace(/[^a-z0-9.-]/g, '')
      .slice(0, 80) || null;

  const page = Math.max(1, Number.parseInt(String(params.page ?? '1'), 10) || 1);
  const sort = toSortKey(params.sort);

  let data;
  try {
    data = await Promise.all([
      listDomains({ status, search, sort, limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE }),
      countDomainsByStatus(),
      countRecentDomains(24),
      getLatestScan(),
      getServerTime(),
    ]);
  } catch (error) {
    // Almost always a missing DATABASE_URL or an unmigrated database. Show the
    // operator what to do without echoing the connection string.
    console.error('[dashboard] query failed:', error instanceof Error ? error.message : error);
    return <SetupNotice />;
  }

  const [domains, counts, recent24h, latestScan, serverNow] = data;

  return (
    <main className="mx-auto min-h-dvh w-full max-w-[1600px] px-4 py-5 sm:px-6">
      <Header
        counts={counts}
        recent24h={recent24h}
        latestScan={latestScan}
        now={serverNow}
        keywords={watchKeywords()}
        tlds={watchTlds()}
      />

      <DomainTable
        initialDomains={domains}
        statuses={[...DOMAIN_STATUSES]}
        activeStatus={status}
        activeSearch={search ?? ''}
        activeSort={sort}
        page={page}
        pageSize={PAGE_SIZE}
        serverNow={serverNow}
        reporter={abuseReportFrom()}
      />
    </main>
  );
}

function SetupNotice() {
  return (
    <main className="mx-auto flex min-h-dvh max-w-xl flex-col justify-center px-6">
      <div className="rounded-lg border border-(--color-warn)/40 bg-(--color-panel) p-6">
        <h1 className="mb-3 text-base text-(--color-warn)">Database not reachable</h1>
        <p className="mb-4 text-(--color-muted)">
          The panel could not query its database. Two things to check:
        </p>
        <ol className="list-inside list-decimal space-y-2 text-(--color-muted)">
          <li>
            <code className="text-(--color-ink)">DATABASE_URL</code> is set in the environment.
          </li>
          <li>
            The schema has been applied — run{' '}
            <code className="text-(--color-ink)">db/schema.sql</code> against the database.
          </li>
        </ol>
        <p className="mt-4 text-xs text-(--color-muted)">
          The specific error is in the server logs; it is deliberately not shown here.
        </p>
      </div>
    </main>
  );
}
