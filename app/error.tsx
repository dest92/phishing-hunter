'use client';

import Link from 'next/link';
import { useEffect } from 'react';

/**
 * Route-level error boundary.
 *
 * Without this, a render-time throw anywhere in the tree leaves a blank page.
 * The user-facing text stays generic on purpose — `error.message` from a server
 * component can carry internal detail, so it goes to the console, not the DOM.
 */
export default function Error({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error('[dashboard] render failed:', error);
  }, [error]);

  return (
    <main className="mx-auto flex min-h-dvh max-w-xl flex-col justify-center px-6">
      <div className="rounded-lg border border-(--color-danger)/40 bg-(--color-panel) p-6">
        <h1 className="mb-2 text-base text-(--color-danger)">Something broke</h1>
        <p className="mb-4 text-(--color-muted)">
          The panel hit an unexpected error. Details are in the server logs
          {error.digest ? (
            <>
              {' '}
              under digest <code className="text-(--color-ink)">{error.digest}</code>
            </>
          ) : null}
          .
        </p>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={reset}
            className="rounded border border-(--color-accent)/50 bg-(--color-accent)/10 px-3 py-1.5 text-xs text-(--color-accent) hover:bg-(--color-accent)/20"
          >
            Try again
          </button>
          <Link
            href="/"
            className="rounded border border-(--color-line) px-3 py-1.5 text-xs text-(--color-muted) hover:text-(--color-ink)"
          >
            Back to dashboard
          </Link>
        </div>
      </div>
    </main>
  );
}
