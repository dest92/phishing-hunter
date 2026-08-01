# Design notes

Why the code looks the way it does. Read this before changing the scanner or the
inspection path.

## Origin

Built against an active smishing campaign in Argentina using the pattern
`<brand-typo>.top/ar` — impersonating Personal, Movistar, Andreani and others.
The analysed case, `persoonal.top/ar`:

- registered the same day the SMS wave started,
- Cloudflare in front, so the origin IP is hidden,
- origin written in Go, with **cloaking**: it returned `404 page not found` to
  everything that was not the targeted victim.

Three of the design decisions below come directly from that case.

## Decisions

### Certificate Transparency as the source

CT logs publish every publicly-trusted certificate within minutes of issuance.
For a campaign that needs HTTPS to look legitimate, that is a mandatory,
public, real-time signal — available before the first victim is contacted.

The alternative sources were rejected:

- **Zone files** — not available for most TLDs without a registry agreement.
- **certstream over WebSocket** — needs a process running 24/7, which does not
  fit a serverless deployment. It would be strictly better if you have a VPS.
- **Commercial brand-protection feeds** — cost money and are the thing this
  project exists to avoid needing.

### Two matching layers

`crt.sh` matches by substring. `persoonal` does not contain `personal`, so
querying the brand alone finds nothing — this is the single most important fact
about the problem, and the reason naive brand monitors miss these campaigns.

- **Layer A**: `%brand%.tld`. Cheap, precise, catches compound names
  (`movistar-pagos.top`).
- **Layer B**: generated typo variants queried directly, *plus* Levenshtein
  filtering applied to everything Layer A returns. A variant we never thought to
  generate still gets caught if it shows up in a Layer A result and is within
  the edit-distance budget.

Variant generation order matters: doubled letters first (the observed
`persoonal` / `movisttar` pattern), then omissions, homoglyphs, and QWERTY
neighbours. Cheapest signal first, because the run may be truncated.

### Rotation instead of full sweeps

Eight brands produce hundreds of variants. At ~1.5 s per polite crt.sh query,
that does not fit in a 60-second serverless function.

Each run therefore queries **every base keyword** plus a rotating window of
variants, indexed by wall-clock time (`floor(now / 15min)`). Consecutive runs
sweep the whole variant space in about two hours. Deriving the window from the
clock rather than from stored state means a missed run costs nothing and there
is no cursor to corrupt.

### Failing quietly on crt.sh

crt.sh returns 502s constantly — often enough that treating a failure as an
incident would mean paging on nothing, every day. So:

- retry with exponential backoff, but only twice inside a scan (backoff eats the
  time budget, and the next scheduled run is 15 minutes away anyway),
- on final failure, skip the term and continue with the others,
- **never** alert about it,
- record `terms_ok` / `terms_failed` in `scan_log`, and surface the ratio in the
  panel header. That is where you look to see whether the scanner is healthy.

A 200 response with an HTML body counts as a failure too — crt.sh serves nginx
error pages with an unhelpful status often enough that checking the status code
alone is not sufficient.

### External scheduler, not Vercel Cron

Vercel's Hobby tier allows **one cron execution per day**. Every 15 minutes needs
Pro. Rather than force a paid plan, the scanner is a plain authenticated HTTP
endpoint that any scheduler can call — cron-job.org, GitHub Actions, a systemd
timer, or Vercel Cron if you do upgrade. The endpoint does not change either way.

### Inspection takes an id, not a URL

The obvious API is `POST /api/inspect {domain}`. It is also an SSRF proxy: an
authenticated user (or anyone who gets a session) can point the server at
anything reachable from it, including cloud metadata.

Taking a **database id** means the server can only ever inspect a domain the
scanner itself recorded from CT. The IP-range checks in `lib/net-guard.ts` are
the second layer, not the only one. See SECURITY.md for the residual DNS
rebinding risk.

### Defanged, unclickable domains

Every hostname in the UI and in Telegram alerts is rendered `persoonal[.]top`,
as plain text with a "copy raw" button — never as an anchor. Two reasons: an
analyst mis-clicking a row should not load live phishing in their browser, and a
visit from your IP tells the operator they are being watched.

### The clock comes from the database

Relative timestamps ("3m ago") need a "now". Calling `Date.now()` during render
is impure and desyncs between server and client. `getServerTime()` reads it from
Postgres, so it is just another value in the payload — and it is the same clock
that wrote the rows.

### No dependencies

One runtime dependency (`@neondatabase/serverless`) besides Next and React. The
Levenshtein implementation, the IP-range checks, the scrypt wrapper and the test
harness are all hand-written, because each dependency in a tool that holds
credentials is supply-chain risk, and because a security tool should be
auditable without first auditing its transitive tree.

## Deliberately out of scope

- **Screenshots** — needs a rendering service (Browserless et al.), which costs
  money and executes attacker JavaScript.
- **Full Levenshtein over a bulk `.top` feed** — there is no crt.sh endpoint for
  "all new domains under a TLD", and `q=.top` is too broad to be usable.
- **Multi-user accounts and roles** — this is a one-operator tool. Put an SSO
  proxy in front of it if you need identity.
- **Automated abuse reports** to registrars and CDNs — worth doing, but a
  mistaken automated report has real consequences, so triage stays human.
- **certstream over WebSocket** — better latency, incompatible with serverless.
