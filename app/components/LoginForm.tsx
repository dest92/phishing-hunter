'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';

/**
 * Single-password login.
 *
 * The `next` path is sanitised here as well as in the middleware: a redirect
 * target that came in on the query string must never be able to point off-site.
 */
function safeNext(value: string): string {
  if (!value.startsWith('/') || value.startsWith('//')) return '/';
  return /^\/[a-zA-Z0-9/_-]{0,120}$/.test(value) ? value : '/';
}

export function LoginForm({ next }: { next: string }) {
  const router = useRouter();
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;

    setPending(true);
    setError(null);
    try {
      const response = await fetch('/api/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password }),
        credentials: 'same-origin',
      });

      if (response.ok) {
        setPassword('');
        router.replace(safeNext(next));
        router.refresh();
        return;
      }

      const data = (await response.json().catch(() => null)) as { error?: string } | null;
      setError(data?.error ?? 'Sign-in failed.');
    } catch {
      setError('Network error. Check your connection and try again.');
    } finally {
      setPending(false);
    }
  }

  return (
    <form onSubmit={onSubmit} className="space-y-4">
      <div>
        <label htmlFor="password" className="mb-1.5 block text-xs text-(--color-muted)">
          Panel password
        </label>
        <input
          id="password"
          name="password"
          type="password"
          autoComplete="current-password"
          required
          autoFocus
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          className="w-full rounded border border-(--color-line) bg-(--color-bg) px-3 py-2 text-(--color-ink) placeholder:text-(--color-muted)/60 focus:border-(--color-accent) focus:outline-none"
          placeholder="••••••••••••"
        />
      </div>

      {error ? (
        <p
          role="alert"
          className="rounded border border-(--color-danger)/40 bg-(--color-danger)/10 px-3 py-2 text-xs text-(--color-danger)"
        >
          {error}
        </p>
      ) : null}

      <button
        type="submit"
        disabled={pending || password.length === 0}
        className="w-full rounded bg-(--color-accent) px-3 py-2 font-medium text-black transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
      >
        {pending ? 'Checking…' : 'Sign in'}
      </button>
    </form>
  );
}
