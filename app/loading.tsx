/**
 * Skeleton shown while the dashboard's queries resolve. Mirrors the real
 * layout's proportions so the page does not jump when data arrives.
 */
export default function Loading() {
  return (
    <main className="mx-auto min-h-dvh w-full max-w-[1600px] px-4 py-5 sm:px-6" aria-busy="true">
      <span className="sr-only">Loading dashboard…</span>

      <div className="mb-5">
        <Bar className="h-5 w-48" />
        <Bar className="mt-2 h-3 w-80" />

        <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          {Array.from({ length: 6 }, (_, index) => (
            <div
              key={index}
              className="rounded border border-(--color-line) bg-(--color-panel) px-3 py-2"
            >
              <Bar className="h-5 w-8" />
              <Bar className="mt-2 h-2.5 w-16" />
            </div>
          ))}
        </div>

        <div className="mt-2 rounded border border-(--color-line) bg-(--color-panel) px-3 py-2">
          <Bar className="h-3 w-72" />
        </div>
      </div>

      <div className="rounded border border-(--color-line) bg-(--color-panel)">
        {Array.from({ length: 8 }, (_, index) => (
          <div
            key={index}
            className="flex items-center gap-4 border-b border-(--color-line)/60 px-3 py-3 last:border-b-0"
          >
            <Bar className="h-3 flex-[3]" />
            <Bar className="h-3 flex-1" />
            <Bar className="h-3 flex-1" />
            <Bar className="h-3 flex-1" />
          </div>
        ))}
      </div>
    </main>
  );
}

function Bar({ className }: { className: string }) {
  return <div className={`animate-pulse rounded bg-(--color-line) ${className}`} />;
}
