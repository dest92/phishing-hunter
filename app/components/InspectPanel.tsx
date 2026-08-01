'use client';

import { useState } from 'react';

import { MAX_NOTES_LENGTH as MAX_NOTES, type DomainRow } from '@/lib/domains';
import { type HttpProbe, type InspectResult, isInspectResult } from '@/lib/inspect-types';
import { defang, relativeTime } from '@/lib/format';
import { abuseReportSubject, buildAbuseReport } from '@/lib/abuse-report';

import { CopyButton } from './DomainBits';

/**
 * Expanded row: passive recon results plus the analyst's notes.
 *
 * Everything rendered here originated from a hostile server, so it is all
 * rendered as React text nodes (escaped) inside <pre>/<span>, never via
 * dangerouslySetInnerHTML, and never as a clickable URL.
 */
export function InspectPanel({
  row,
  busy,
  now,
  reporter,
  onInspect,
  onSaveNotes,
}: {
  row: DomainRow;
  busy: boolean;
  /** Shared render clock; see getServerTime(). */
  now: number;
  /** Signature for generated abuse reports (ABUSE_REPORT_FROM). */
  reporter: string | null;
  onInspect: () => void;
  onSaveNotes: (notes: string) => void;
}) {
  const [notes, setNotes] = useState(row.notes ?? '');
  // Guarded, not cast: the column is JSONB written by whichever version of
  // this code was deployed at the time.
  const data = isInspectResult(row.inspect_data) ? row.inspect_data : null;
  const dirty = notes !== (row.notes ?? '');

  return (
    <div className="space-y-3">
      {/* The card titles below are h3. Without this the document jumps h1 -> h3,
          which is exactly what a screen-reader user uses to navigate by. */}
      <h2 className="sr-only">Inspection details for {row.domain}</h2>

      {/* Toolbar: action, freshness, and the at-a-glance verdict chips. */}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <button
          type="button"
          onClick={onInspect}
          disabled={busy}
          className="rounded border border-(--color-info)/50 bg-(--color-info)/10 px-3 py-1.5 text-xs text-(--color-info) transition-colors hover:bg-(--color-info)/20 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {busy ? 'inspecting…' : data ? 'Re-inspect' : 'Inspect'}
        </button>
        <span className="text-xs text-(--color-muted)">
          {row.last_inspect
            ? `last inspected ${relativeTime(row.last_inspect, now)} ago`
            : 'never inspected'}
        </span>
        {data ? <SignalChips data={data} /> : null}
      </div>

      {data ? (
        <ul className="space-y-1 text-xs text-(--color-muted)">
          {data.signals.notes.map((note) => (
            <li key={note} className="flex gap-2">
              <span aria-hidden className="text-(--color-accent)">
                ›
              </span>
              <span>{note}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-xs text-(--color-muted)">
          Not inspected yet. Passive recon only: DNS, public RDAP, and GET requests to the
          configured paths. No credentials are sent and no JavaScript is executed.
        </p>
      )}

      {/*
        One flowing grid for the notes card and every finding card. An earlier
        two-column split put notes in a fixed sidebar, which left a tall empty
        gap whenever the notes were shorter than the findings.
      */}
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        <Card title="analyst notes">
          <label htmlFor={`notes-${row.id}`} className="sr-only">
            Analyst notes for {row.domain}
          </label>
          <textarea
            id={`notes-${row.id}`}
            value={notes}
            maxLength={MAX_NOTES}
            rows={6}
            onChange={(event) => setNotes(event.target.value)}
            placeholder="Abuse report filed, registrar contacted, SMS sample, …"
            className="w-full resize-y rounded border border-(--color-line) bg-(--color-bg) px-2 py-1.5 text-xs focus:border-(--color-accent) focus:outline-none"
          />
          <div className="mt-1.5 flex items-center justify-between">
            <span
              className={`text-[11px] ${
                notes.length > MAX_NOTES * 0.9 ? 'text-(--color-warn)' : 'text-(--color-muted)'
              }`}
            >
              {notes.length}/{MAX_NOTES}
            </span>
            <button
              type="button"
              disabled={!dirty || busy}
              onClick={() => onSaveNotes(notes)}
              className={`rounded border px-2.5 py-1 text-xs transition-colors disabled:opacity-30 ${
                dirty
                  ? 'border-(--color-accent)/50 text-(--color-accent) hover:bg-(--color-accent)/10'
                  : 'border-(--color-line) text-(--color-muted)'
              }`}
            >
              {dirty ? 'Save notes' : 'Saved'}
            </button>
          </div>
        </Card>

        <AbuseReportCard row={row} data={data} reporter={reporter} now={now} />

        {data ? <Findings data={data} now={now} /> : null}
      </div>
    </div>
  );
}

/**
 * Ready-to-send abuse report, assembled from the evidence already on screen.
 *
 * Detection is only half the job; the report is what actually gets a domain
 * suspended, and retyping registrar, dates and IPs by hand is where the time
 * goes. The text is generated by a pure function so it stays testable.
 */
function AbuseReportCard({
  row,
  data,
  reporter,
  now,
}: {
  row: DomainRow;
  data: InspectResult | null;
  reporter: string | null;
  now: number;
}) {
  const [open, setOpen] = useState(false);

  const report = buildAbuseReport({
    domain: row.domain,
    keyword: row.keyword,
    firstSeen: row.first_seen,
    certIssued: row.cert_issued,
    inspection: data,
    reporter,
    now,
  });

  return (
    <Card title="abuse report">
      <p className="mb-2 text-[11px] leading-relaxed text-(--color-muted)">
        Pre-filled from the evidence above, for the registrar, the hosting provider or your CERT.{' '}
        {data ? null : 'Run an inspection first for a stronger report.'}
      </p>

      <div className="flex flex-wrap gap-2">
        <CopyButton value={report} label="copy report" />
        <button
          type="button"
          onClick={() => setOpen((current) => !current)}
          aria-expanded={open}
          className="text-[11px] text-(--color-muted) transition-colors hover:text-(--color-ink)"
        >
          {open ? 'hide preview' : 'preview'}
        </button>
        <CopyButton value={abuseReportSubject(row.domain, row.keyword)} label="copy subject" />
      </div>

      {open ? (
        /* Rendered as escaped text in a <pre>; the report embeds
           attacker-controlled strings such as the registrar name. */
        <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap break-all rounded bg-(--color-bg) p-2 text-[11px] leading-relaxed text-(--color-muted)">
          {report}
        </pre>
      ) : null}
    </Card>
  );
}

function SignalChips({ data }: { data: InspectResult }) {
  const age = data.signals.domainAgeDays;
  return (
    <span className="flex flex-wrap gap-1.5">
      {age !== null ? (
        <Signal
          tone={age <= 2 ? 'danger' : age <= 30 ? 'warn' : 'muted'}
          label={`registered ${age}d ago`}
        />
      ) : (
        <Signal tone="muted" label="registration date unknown" />
      )}
      {data.signals.behindCloudflare ? <Signal tone="info" label="behind Cloudflare" /> : null}
      {data.signals.goTrafficGate ? (
        <Signal tone="danger" label="Go traffic gate (cloaking)" />
      ) : null}
    </span>
  );
}

function Findings({ data, now }: { data: InspectResult; now: number }) {
  return (
    <>
      <Card title="registration (RDAP)">
        <Field label="registered" value={formatDate(data.rdap.registeredAt)} />
        <Field label="updated" value={formatDate(data.rdap.updatedAt)} />
        <Field label="expires" value={formatDate(data.rdap.expiresAt)} />
        <Field label="registrar" value={data.rdap.registrar ?? '—'} />
        <Field label="status" value={data.rdap.statuses.join(', ') || '—'} />
        {data.rdap.error ? <Field label="error" value={data.rdap.error} tone="warn" /> : null}
      </Card>

      <Card title="dns">
        <Field label="A" value={data.dns.a.join(', ') || '—'} />
        <Field label="AAAA" value={data.dns.aaaa.join(', ') || '—'} />
        <Field label="NS" value={data.dns.ns.join(', ') || '—'} />
        <Field label="MX" value={data.dns.mx.join(', ') || '—'} />
        {data.dns.txt.length > 0 ? <Field label="TXT" value={data.dns.txt.join(' | ')} /> : null}
        {data.dns.error ? <Field label="note" value={data.dns.error} tone="warn" /> : null}
      </Card>

      {data.ips.some((ip) => ip.org || ip.asn || ip.country) ? (
        <Card title="addresses">
          {data.ips.map((ip) => (
            <Field
              key={ip.ip}
              label={ip.ip}
              value={[ip.org, ip.asn, ip.country].filter(Boolean).join(' · ') || '—'}
            />
          ))}
        </Card>
      ) : null}

      {data.http.map((probe) => (
        <HttpCard key={probe.url} probe={probe} />
      ))}

      <p className="col-span-full text-[11px] text-(--color-muted)">
        inspected {relativeTime(data.inspectedAt, now)} ago
      </p>
    </>
  );
}

function HttpCard({ probe }: { probe: HttpProbe }) {
  const statusTone =
    probe.status === null
      ? 'text-(--color-muted)'
      : probe.status >= 500
        ? 'text-(--color-danger)'
        : probe.status >= 400
          ? 'text-(--color-warn)'
          : 'text-(--color-accent)';

  return (
    <Card title="http" subtitle={defang(stripScheme(probe.url))}>
      <Field
        label="status"
        value={probe.status === null ? '—' : String(probe.status)}
        valueClass={statusTone}
      />
      {probe.redirectTo ? <Field label="location" value={defang(probe.redirectTo)} /> : null}
      {Object.entries(probe.headers)
        .filter(([name]) => name !== 'location')
        .map(([name, value]) => (
          <Field key={name} label={name} value={value} />
        ))}
      {probe.error ? <Field label="error" value={probe.error} tone="warn" /> : null}
      {probe.goTrafficGate ? (
        <p className="mt-2 rounded border border-(--color-danger)/40 bg-(--color-danger)/10 px-2 py-1.5 text-[11px] text-(--color-danger)">
          Body is exactly Go&apos;s <code>404 page not found</code> — the origin is a traffic gate
          that only renders the phishing page for targeted visitors.
        </p>
      ) : null}
      {probe.bodySnippet ? (
        <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-(--color-bg) p-2 text-[11px] text-(--color-muted)">
          {probe.bodySnippet}
        </pre>
      ) : null}
    </Card>
  );
}

function stripScheme(url: string): string {
  return url.replace(/^https?:\/\//, '');
}

function formatDate(value: string | null): string {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : date.toISOString().replace('T', ' ').slice(0, 19);
}

function Card({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="min-w-0 rounded border border-(--color-line) bg-(--color-panel) p-3">
      <h3 className="mb-2 text-[11px] uppercase tracking-wider text-(--color-muted)">
        {title}
        {/* Hostnames are never uppercased — SHOUTING a domain misreads as a
            different string and hurts character-by-character comparison. */}
        {subtitle ? (
          <span className="ml-2 normal-case tracking-normal text-(--color-ink)">{subtitle}</span>
        ) : null}
      </h3>
      <div className="space-y-1">{children}</div>
    </div>
  );
}

function Field({
  label,
  value,
  tone = 'default',
  valueClass = '',
}: {
  label: string;
  value: string;
  tone?: 'default' | 'warn';
  valueClass?: string;
}) {
  return (
    <div className="grid grid-cols-[7rem_minmax(0,1fr)] gap-2 text-xs">
      <span className="truncate text-(--color-muted)">{label}</span>
      <span
        className={`break-all ${valueClass || (tone === 'warn' ? 'text-(--color-warn)' : 'text-(--color-ink)')}`}
      >
        {value}
      </span>
    </div>
  );
}

function Signal({ label, tone }: { label: string; tone: 'danger' | 'warn' | 'info' | 'muted' }) {
  const toneClass = {
    danger: 'border-(--color-danger)/50 bg-(--color-danger)/10 text-(--color-danger)',
    warn: 'border-(--color-warn)/50 bg-(--color-warn)/10 text-(--color-warn)',
    info: 'border-(--color-info)/50 bg-(--color-info)/10 text-(--color-info)',
    muted: 'border-(--color-line) text-(--color-muted)',
  }[tone];

  return <span className={`rounded border px-2 py-0.5 text-[11px] ${toneClass}`}>{label}</span>;
}
