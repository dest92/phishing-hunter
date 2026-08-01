'use client';

import { useRouter } from 'next/navigation';
import { useState, useTransition } from 'react';

type ScanSummary = {
  termsOk?: number;
  termsFailed?: number;
  newDomains?: string[];
  truncated?: boolean;
};

/** "Scan now" and "Sign out". Both hit same-origin, cookie-authenticated routes. */
export function HeaderActions() {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [scanning, setScanning] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function scanNow() {
    if (scanning) return;
    setScanning(true);
    setMessage('scanning…');
    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      });
      const data = (await response.json().catch(() => null)) as
        | (ScanSummary & { error?: string })
        | null;

      if (!response.ok) {
        setMessage(data?.error ?? `scan failed (${response.status})`);
        return;
      }

      const found = data?.newDomains?.length ?? 0;
      setMessage(
        `${found} new · ${data?.termsOk ?? 0} ok / ${data?.termsFailed ?? 0} failed${
          data?.truncated ? ' · time budget hit' : ''
        }`,
      );
      startTransition(() => router.refresh());
    } catch {
      setMessage('network error');
    } finally {
      setScanning(false);
    }
  }

  async function signOut() {
    await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => null);
    router.replace('/login');
    router.refresh();
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      {message ? (
        <span aria-live="polite" className="text-xs text-(--color-muted)">
          {message}
        </span>
      ) : null}

      <button
        type="button"
        onClick={scanNow}
        disabled={scanning || pending}
        className="rounded border border-(--color-accent)/50 bg-(--color-accent)/10 px-3 py-1.5 text-xs text-(--color-accent) transition-colors hover:bg-(--color-accent)/20 disabled:cursor-not-allowed disabled:opacity-40"
      >
        {scanning ? 'scanning…' : 'Scan now'}
      </button>

      <button
        type="button"
        onClick={signOut}
        className="rounded border border-(--color-line) px-3 py-1.5 text-xs text-(--color-muted) transition-colors hover:border-(--color-danger)/50 hover:text-(--color-danger)"
      >
        Sign out
      </button>
    </div>
  );
}
