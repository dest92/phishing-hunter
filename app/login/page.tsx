import { LoginForm } from '../components/LoginForm';

export const dynamic = 'force-dynamic';

export const metadata = { title: 'Sign in — phishing-hunter' };

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = await searchParams;

  // Sanitise the post-login destination here, before it is ever serialised into
  // the page. The client re-checks it too, but an attacker-supplied absolute URL
  // should not reach the browser at all.
  const requested = typeof params.next === 'string' ? params.next : '/';
  const next =
    requested.startsWith('/') &&
    !requested.startsWith('//') &&
    /^\/[a-zA-Z0-9/_-]{0,120}$/.test(requested)
      ? requested
      : '/';

  return (
    <main className="flex min-h-dvh items-center justify-center p-6">
      <div className="w-full max-w-sm">
        <div className="mb-6 text-center">
          <div className="mb-2 text-2xl tracking-tight text-(--color-accent)">
            phishing<span className="text-(--color-muted)">-</span>hunter
          </div>
          <p className="text-xs text-(--color-muted)">
            Certificate Transparency monitoring console
          </p>
        </div>

        <div className="rounded-lg border border-(--color-line) bg-(--color-panel) p-5 shadow-2xl shadow-black/50">
          <LoginForm next={next} />
        </div>

        <p className="mt-4 text-center text-[11px] leading-relaxed text-(--color-muted)">
          Authorised users only. Access attempts are rate limited.
        </p>
      </div>
    </main>
  );
}
