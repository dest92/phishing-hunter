# phishing-hunter

Catch brand-impersonation domains the day they are registered.

`phishing-hunter` watches [Certificate Transparency](https://certificate.transparency.dev/)
for domains that impersonate the brands you care about, alerts you on Telegram,
and gives you a console to triage and passively investigate each one.

It is **not** tied to any particular country, brand or TLD — everything it hunts
for is configuration. See [Adapting it to your brands](#adapting-it-to-your-brands).

> 🇦🇷 **[Léelo en español →](README.es.md)**

---

## Why Certificate Transparency

Every publicly-trusted TLS certificate is published to append-only CT logs
within minutes of being issued. A phishing operator registers a domain, points
it at Cloudflare, gets a certificate — and that certificate is public before the
first SMS goes out. Watching CT means you find the domain **before or at the same
time as** the victims do, not days later from an abuse report.

## Why plain brand search is not enough

This tool exists because of a specific, real failure mode.

The Argentine smishing wave it was built against used `persoonal.top/ar` to
impersonate the telco Personal. Searching crt.sh for `personal` **does not find
`persoonal`** — crt.sh matches by substring, and "persoonal" does not contain
"personal". A naive brand monitor sees nothing.

So the scanner runs two layers:

| Layer              | Query                                                      | Catches                                                           |
| ------------------ | ---------------------------------------------------------- | ----------------------------------------------------------------- |
| **A — substring**  | `%personal%.top`                                           | `personal-pagos.top`, `mipersonal.top`                            |
| **B — typosquats** | generated variants, plus Levenshtein ≤ N over every result | `persoonal.top`, `movisttar.top`, `andreanni.top`, `m0vistar.top` |

Layer B generates doubled letters, dropped letters, homoglyphs (`o`→`0`) and
QWERTY-neighbour slips. The full variant space is far too large to probe in one
run, so each run takes a **rotating window** of it — consecutive runs sweep the
whole space over a couple of hours, while every base keyword is checked every run.

## What it does per finding

- **Detect** — a new domain matching your keywords appears in CT.
- **Alert** — one Telegram message per scan (never one per domain), with the
  hostnames defanged (`persoonal[.]top`) so nobody taps one from a notification.
- **Investigate** — passive recon on demand:
  - DNS (A/AAAA/NS/MX/TXT)
  - RDAP registration date, registrar, status — **age is the single strongest
    signal**; a domain registered hours ago is not a coincidence
  - HTTP response status, headers and a body snippet
  - **Cloaking detection**: a body of exactly `404 page not found` is Go's
    `http.NotFound`, i.e. a traffic gate that only renders the phishing page for
    the targeted victim and shows everyone else a 404. This was the key finding
    in the original investigation and it is flagged automatically.
- **Triage** — status (`new` / `confirmed` / `false positive` / `taken down`)
  and free-text notes per domain, drivable entirely from the keyboard
  (`j`/`k` to move, `1`–`4` to set a status, `x` to select, `e` to expand, `?`
  for the full list). Select several and mark them in one action — after a scan
  surfaces twenty domains, most of them get the same verdict.
- **Report** — a pre-filled abuse report per domain, assembled from the evidence
  already gathered: registration date, registrar, nameservers, addresses, the
  observed HTTP behaviour, and an explicit statement that the investigation was
  passive. Copy it and send it to the registrar, the CDN or your CERT.

---

## Quick start

**Requirements:** Node 20.11+, a Postgres database, and somewhere to host a
Next.js app. The defaults target [Neon](https://neon.tech) + [Vercel](https://vercel.com)
free tiers, but nothing is Vercel-specific except one deploy step.

```bash
git clone https://github.com/<you>/phishing-hunter.git
cd phishing-hunter
npm install

# 1. Create your local config
cp .env.example .env.local

# 2. Generate the two secrets (run it twice — they must differ)
npm run gen-secret     # -> SESSION_SECRET
npm run gen-secret     # -> CRON_SECRET

# 3. Set a panel password (stored as a scrypt hash, not plaintext)
npm run hash-password  # -> PANEL_PASSWORD_HASH

# 4. Create the schema in your database
psql "$DATABASE_URL" -f db/schema.sql
#    (or paste db/schema.sql into the Neon SQL editor)

# 5. Verify and run
npm run check          # lint + typecheck + tests
npm run dev
```

Open <http://localhost:3000>, sign in, and press **Scan now**.

### Deploy

1. Push the repo to GitHub and import it in Vercel (or run `npm run build && npm start`
   anywhere else).
2. Set the environment variables from `.env.example` in your host's dashboard.
3. Apply `db/schema.sql` to your production database.
4. Point a scheduler at the scanner (below).

### Scheduling the scanner

The scanner is a plain HTTP endpoint, so any scheduler works:

```
POST https://<your-app>/api/cron/scan
Header: X-Cron-Secret: <your CRON_SECRET>
```

`Authorization: Bearer <CRON_SECRET>` is accepted too. The secret must go in a
**header** — passing it in the query string is deliberately unsupported, because
URLs end up in access logs, proxy logs and `Referer`.

**Vercel's free tier only allows one cron execution per day**, which is useless
here. Use an external scheduler instead — [cron-job.org](https://cron-job.org) is
free, does 1-minute granularity and supports custom headers. Every 15 minutes is
a good default. A GitHub Actions schedule or a systemd timer works equally well.

If you later move to Vercel Pro, add a `vercel.json` with a `crons` entry — the
endpoint does not change.

### Telegram alerts (optional)

1. Message [@BotFather](https://t.me/BotFather) → `/newbot` → copy the token.
2. Send your new bot any message (the chat has to exist before you can post to it).
3. Open `https://api.telegram.org/bot<TOKEN>/getUpdates` and read
   `"chat":{"id":...}`.
4. Set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`.

Leave them empty and alerting is simply off — the scanner still runs and the
panel still fills up.

---

## Adapting it to your brands

Nothing about the detection logic is hardcoded. Everything below is an
environment variable, so you can use this for any country, sector or brand set
without touching code:

```bash
# Spanish banks instead of Argentine telcos
WATCH_KEYWORDS="santander,bbva,caixabank,sabadell,correos"
WATCH_TLDS="top,xyz,shop,cfd,icu"

# Or cast the widest possible net (noisy — expect false positives)
WATCH_TLDS=""          # empty = every TLD
TYPO_MAX_DISTANCE="2"

# Campaign-specific paths to probe during inspection
INSPECT_PATHS="/,/login,/es"

# Never alert on domains you own
IGNORE_DOMAINS="mycompany.com,.mycompany.top"
```

Tuning notes:

- **`TYPO_MAX_DISTANCE=1`** is precise, `2` is the sweet spot, `3+` is noise.
  Brands shorter than 5 characters skip fuzzy matching entirely — at that length
  almost everything is within edit distance 2 of everything.
- **More keywords costs time, not money.** Each keyword is one crt.sh query with
  a polite delay, and the scan budgets itself to finish inside a 60-second
  function. Past roughly 12 keywords, either raise `SCAN_BUDGET_MS` and host
  somewhere without the 60s ceiling, or accept that a run may be truncated (it
  reports `truncated: true`, and the rotation means the next run continues).
- **crt.sh fails constantly.** 502s are normal, not a bug. A failing term is
  skipped silently and retried on the next run; the `terms ok / failed` counter
  in the header is how you watch scanner health. It will never page you because
  crt.sh is having a bad day.

Full variable reference: [`.env.example`](.env.example).

---

## Security

This tool holds a list of live phishing infrastructure and can make your server
fetch attacker-controlled hosts. It is built accordingly:

- Single-password login with **scrypt** hashing, constant-time comparison, a
  minimum response time, and database-backed rate limiting.
- Signed, expiring, `HttpOnly` + `Secure` + `SameSite=Lax` session cookies whose
  MAC covers the expiry, so a client cannot extend its own session.
- CSRF protection via `Origin` verification on every state-changing request.
- Strict CSP with per-request nonces, plus HSTS, `frame-ancestors 'none'`,
  `Referrer-Policy: no-referrer`, and `noindex` everywhere.
- **SSRF defence**: inspection targets are addressed by database id (never a
  user-supplied URL), hostnames are strictly validated, and every resolved
  address is checked against private, loopback, link-local, CGNAT and cloud
  metadata ranges before any request is made.
- Response bodies are size-capped, control characters are stripped, and
  everything is rendered as escaped text — never as HTML, never as a clickable
  link.
- No secret is logged, returned to a client, or committed. `.env*` is git-ignored
  except the placeholder example.

Full threat model, residual risks, and how to report a vulnerability:
**[SECURITY.md](SECURITY.md)**.

## Legal and ethical scope

`phishing-hunter` performs **passive reconnaissance only**: public CT logs,
public DNS, public RDAP, and unauthenticated `GET` requests to a small,
configured list of paths on the suspect host.

It does not authenticate, submit data, execute JavaScript, brute-force paths,
enumerate, exploit, or attempt to evade any access control. It is a defensive
tool for detecting impersonation and reporting it to registrars, CDNs and CERTs.

You are responsible for using it lawfully in your jurisdiction.

## Development

```bash
npm run dev         # dev server
npm test            # dependency-free test suite
npm run typecheck   # tsc --noEmit
npm run lint        # eslint
npm run format      # prettier
npm run check       # everything CI runs
```

The tests deliberately use no framework — a security tool should be auditable
without first auditing its test harness.

The UI is checked against axe-core (WCAG 2.1 AA) on the login page, the
dashboard, the expanded inspection panel and the mobile layout, plus manual
checks that axe cannot make: focus moves into the shortcut dialog, stays trapped
while it is open, returns to the opener on close, and the keyboard cursor is
announced to screen readers.

## Licence

[MIT](LICENSE)
