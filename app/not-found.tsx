import Link from 'next/link';

export default function NotFound() {
  return (
    <main className="mx-auto flex min-h-dvh max-w-xl flex-col justify-center px-6">
      <div className="rounded-lg border border-(--color-line) bg-(--color-panel) p-6">
        <h1 className="mb-2 text-base text-(--color-warn)">404</h1>
        <p className="mb-4 text-(--color-muted)">No such page in this console.</p>
        <Link
          href="/"
          className="inline-block rounded border border-(--color-line) px-3 py-1.5 text-xs text-(--color-muted) hover:text-(--color-ink)"
        >
          Back to dashboard
        </Link>
      </div>
    </main>
  );
}
