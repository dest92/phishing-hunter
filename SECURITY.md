# Security

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Use GitHub's private vulnerability reporting on this repository
(_Security → Report a vulnerability_), or contact the maintainer directly. Include
what you found, how to reproduce it, and what an attacker gets out of it. You
will get an acknowledgement as soon as the maintainer sees it.

This is a volunteer-maintained project — there is no bug bounty, but credit is
given in the release notes unless you would rather stay anonymous.

---

## Threat model

The panel stores a list of live phishing infrastructure and, on request, makes
the server contact attacker-controlled hosts. That produces four adversaries
worth designing against:

| #   | Adversary                       | What they want                                                       |
| --- | ------------------------------- | -------------------------------------------------------------------- |
| 1   | Anyone on the internet          | Read the findings, or get the panel to make requests for them        |
| 2   | The phishing operator           | Learn they are being watched; feed poisoned data back into the panel |
| 3   | A passive network observer      | Learn which domains you are investigating                            |
| 4   | Anyone who reads the repository | Find a credential in the source or the git history                   |

## Controls

### Authentication and sessions

- Single shared password. `PANEL_PASSWORD_HASH` (scrypt, N=16384, r=8, p=1,
  16-byte random salt) is the recommended form, so the plaintext never exists in
  the hosting dashboard, CI, or a log. `PANEL_PASSWORD` is supported as a
  lower-friction fallback and is still compared in constant time.
- Verification uses `crypto.timingSafeEqual`; the plaintext path pads both
  operands to a fixed length first. Neither path uses `===`.
- Login has a **minimum response time** (250 ms), so a configuration error, a
  missing user and a wrong password are indistinguishable by timing.
- **Rate limiting is database-backed**, not in-memory. On serverless, an
  in-process counter is bypassed by concurrency — every cold start gets a fresh
  map. The limiter fails _open_ on a database error, because a monitoring panel
  that cannot be reached during an incident is worse than an unthrottled guess
  against a scrypt hash that is already rate-limited by its own cost.
- Sessions are stateless signed tokens: `v1.<expiry>.<random>.<HMAC-SHA256>`.
  The MAC covers the expiry, so a client cannot extend its own session.
  Cookies are `HttpOnly`, `Secure` (in production), `SameSite=Lax`, path-scoped.
- **Revocation**: rotate `SESSION_SECRET`. Every outstanding session dies
  immediately. That is the kill switch if a laptop goes missing.

### Request-level protections

- Everything except `/login`, `/api/login` and `/api/cron/*` is gated in
  `proxy.ts`, so a newly added page is protected by default rather than by
  someone remembering to protect it.
- The auth gate is **not** skipped for prefetch requests — a common
  misconfiguration that lets a prefetched page bypass the check.
- Every state-changing request verifies the `Origin` header against the
  configured public URL (or the forwarded Host). A missing `Origin` on a POST is
  rejected. This backs up `SameSite=Lax` rather than relying on it alone.
- JSON bodies are size-capped before parsing. All input is validated against
  allowlists — statuses, hostnames, paths, integer ids — never cast.
- The `?next=` redirect parameter is sanitised in the proxy, again on the server
  page, and again on the client before navigating. It can only ever be a
  same-site absolute path.

### The scanner endpoint

- `/api/cron/scan` authenticates with `CRON_SECRET` in a header
  (`X-Cron-Secret` or `Authorization: Bearer`), compared in constant time.
- **Query-string secrets are deliberately unsupported.** URLs are logged by
  every layer of the stack and leak through `Referer`.
- The dashboard's "Scan now" button uses a _separate_ route (`/api/scan`) that
  authenticates with the session cookie, so `CRON_SECRET` never has to be
  present in the browser.

### SSRF

The inspection feature is the highest-risk surface: it makes the server fetch a
host chosen from data an attacker controls. Layered defences:

1. **The endpoint takes a database id, not a hostname or URL.** It can only ever
   inspect a domain the scanner already recorded from Certificate Transparency.
   Even an authenticated user cannot turn it into a general-purpose fetch proxy.
2. Hostnames are validated with a strict LDH regex. Rejected: URLs, ports,
   userinfo, paths, IP literals, punycode, and reserved namespaces (`.local`,
   `.internal`, `.onion`, …).
3. The name is resolved **first**, and every returned address is checked against
   private, loopback, link-local (including `169.254.169.254`), CGNAT,
   benchmarking, documentation, multicast and reserved ranges — for IPv4, IPv6,
   IPv4-mapped IPv6, 6to4 and NAT64 forms. Unparseable addresses count as
   blocked. If any address fails, no HTTP request is made.
4. Requests use `redirect: 'manual'`, a 10-second timeout, and `GET` only.
5. Response bodies are capped at 64 KB and only a 500-character snippet is kept.

### Handling hostile data

Everything from crt.sh, DNS, RDAP and the suspect's own HTTP responses is
attacker-controlled:

- Control characters, ANSI escapes and Unicode bidi overrides are stripped from
  every stored string, so a hostile hostname cannot corrupt a log line, a
  terminal, or the rendered page.
- Response headers are kept by **allowlist**, so cookies and auth headers are
  never stored.
- The UI renders everything as React text nodes. No `dangerouslySetInnerHTML`
  anywhere in the codebase.
- Telegram messages are HTML-escaped before sending, so a hostname containing
  `<` cannot inject markup into your alert.
- Domains are rendered **defanged** (`persoonal[.]top`) and are never anchors.
  A stray click from an analyst is both a risk and a tip-off to the operator.

### Content Security Policy

Set per-request in `proxy.ts` with a fresh nonce:

```
default-src 'none'; script-src 'self' 'nonce-…' 'strict-dynamic';
style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self';
form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'
```

Plus HSTS (2 years, preload), `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive
`Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, and
`X-Robots-Tag: noindex` — reinforced by `robots.txt` and page metadata, because
this panel must never be indexed.

`style-src` needs `'unsafe-inline'` because Next inlines critical CSS. No user
input reaches a style attribute, so this does not create an injection path.

### Secrets

- Every secret is read through `lib/env.ts`, never inlined at a call site.
- Errors about configuration name the _variable_, never the value.
- Telegram failures are swallowed without logging the request URL, because the
  URL contains the bot token.
- `.gitignore` excludes `.env*` except `.env.example`, which contains only
  obvious placeholders.
- CI runs CodeQL and `npm audit`; Dependabot keeps dependencies current.
- Direct runtime dependencies: **one** (`@neondatabase/serverless`), plus Next
  and React. The test suite has no dependencies at all. This is deliberate —
  every dependency is supply-chain risk in a tool that holds credentials.

### Privacy

- Rate-limit buckets store a **salted SHA-256 prefix** of the client IP, never
  the address. A dump of that table is not a visitor log.
- IP geolocation enrichment is **off by default** (`ENABLE_IP_GEO=false`): it
  discloses to a third party which infrastructure you are investigating. When
  enabled, the endpoint must be `https://` — plaintext providers are rejected.
- `Referrer-Policy: no-referrer` keeps suspect domain names out of third-party
  logs.

---

## Known residual risks

Stated plainly, because a security tool that hides its gaps is worse than one
that names them.

- **DNS rebinding (TOCTOU).** Addresses are validated at resolution time, and
  the HTTP request that follows resolves the name again. A hostile authoritative
  nameserver with a very low TTL could return a public address to the check and
  a private one to the fetch. Fully closing this requires pinning the validated
  IP into the connection, which breaks TLS SNI and certificate validation.
  Mitigating factors: the target must already be a CT-recorded domain in your
  database, the request is `GET`-only with manual redirects, and only a 500-char
  snippet is retained. If you run this inside a network where reaching an
  internal host would be catastrophic, deploy it in an isolated network segment
  with egress filtering.
- **Single shared password, no MFA.** Appropriate for a one-operator tool; it is
  not a multi-user system. Everyone with the password is the same principal, and
  there is no audit trail of who changed a status. If you need per-user identity,
  put an SSO proxy in front of it.
- **Rate limiter fails open** on database errors (see above — a deliberate
  availability trade-off).
- **`X-Forwarded-For` is trusted** for rate-limit bucketing. Correct on Vercel
  and any platform that overwrites the header at the edge. If you self-host
  behind a proxy that passes it through unmodified, an attacker can rotate
  buckets and evade the limiter. Configure your proxy to overwrite it.
- **crt.sh is a single point of failure** for detection. If it is down, you are
  not detecting anything — the panel shows the scanner as stale, which is the
  signal to check. There is no second CT source in this version.
- **Detection is best-effort, not a guarantee.** A domain that never obtains a
  publicly-logged certificate will not appear. Neither will a lookalike whose
  edit distance exceeds your configured threshold. Absence of findings is not
  evidence of absence of a campaign.

## Operational advice

- Use `PANEL_PASSWORD_HASH`, not `PANEL_PASSWORD`.
- Use different values for `SESSION_SECRET` and `CRON_SECRET`, and generate both
  with `npm run gen-secret` — not by typing something memorable.
- Rotate `SESSION_SECRET` if you suspect a session was captured; it invalidates
  everything instantly.
- Keep `PUBLIC_BASE_URL` set in production. It makes the CSRF `Origin` check
  exact rather than inferred from a forwarded header.
- Restrict database access to your application. The `domains` table is a
  target-list of live infrastructure and your triage notes.
- If you fork this and add a page, confirm it is behind the proxy's matcher.
