'use client';

import { useState } from 'react';

import type { DomainRow } from '@/lib/domains';
import type { HttpProbe, InspectResult } from '@/lib/inspect';
import { defang, relativeTime } from '@/lib/format';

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
  onInspect,
  onSaveNotes,
}: {
  row: DomainRow;
  busy: boolean;
  onInspect: () => void;
  onSaveNotes: (notes: string) => void;
}) {
  const [notes, setNotes] = useState(row.notes ?? '');
  const data = row.inspect_data;
  const dirty = notes !== (row.notes ?? '');

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
      <div className="min-w-0 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onInspect}
            disabled={busy}
            className="rounded border border-(--color-info)/50 bg-(--color-info)/10 px-3 py-1.5 text-xs text-(--color-info) hover:bg-(--color-info)/20 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {busy ? 'inspecting…' : data ? 'Re-inspect' : 'Inspect'}
          </button>
          <span className="text-xs text-(--color-muted)">
            {row.last_inspect ? `last inspected ${relativeTime(row.last_inspect)} ago` : 'never inspected'}
          </span>
        </div>

        {data ? <Findings data={data} /> : (
          <p className="text-xs text-(--color-muted)">
            Passive recon only: DNS, public RDAP, and GET requests to the configured paths.
            No credentials are sent and no JavaScript is executed.
          </p>
        )}
      </div>

      <div className="min-w-0">
        <label htmlFor={`notes-${row.id}`} className="mb-1.5 block text-xs text-(--color-muted)">
          Analyst notes
        </label>
        <textarea
          id={`notes-${row.id}`}
          value={notes}
          maxLength={4000}
          rows={8}
          onChange={(event) => setNotes(event.target.value)}
          placeholder="Abuse report filed, registrar contacted, SMS sample, …"
          className="w-full resize-y rounded border border-(--color-line) bg-(--color-bg) px-2 py-1.5 text-xs focus:border-(--color-accent) focus:outline-none"
        />
        <div className="mt-1.5 flex items-center justify-between">
          <span className="text-[11px] text-(--color-muted)">{notes.length}/4000</span>
          <button
            type="button"
            disabled={!dirty || busy}
            onClick={() => onSaveNotes(notes)}
            className="rounded border border-(--color-line) px-2.5 py-1 text-xs text-(--color-muted) hover:text-(--color-ink) disabled:opacity-30"
          >
            {dirty ? 'Save notes' : 'Saved'}
          </button>
        </div>
      </div>
    </div>
  );
}

function Findings({ data }: { data: InspectResult }) {
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-1.5">
        {data.signals.domainAgeDays !== null ? (
          <Signal
            tone={data.signals.domainAgeDays <= 2 ? 'danger' : data.signals.domainAgeDays <= 30 ? 'warn' : 'muted'}
            label={`registered ${data.signals.domainAgeDays}d ago`}
          />
        ) : (
          <Signal tone="muted" label="registration date unknown" />
        )}
        {data.signals.behindCloudflare ? <Signal tone="info" label="behind Cloudflare" /> : null}
        {data.signals.goTrafficGate ? <Signal tone="danger" label="Go traffic gate (cloaking)" /> : null}
      </div>

      {data.signals.notes.length > 0 ? (
        <ul className="space-y-1 text-xs text-(--color-muted)">
          {data.signals.notes.map((note) => (
            <li key={note} className="flex gap-2">
              <span aria-hidden className="text-(--color-accent)">›</span>
              <span>{note}</span>
            </li>
          ))}
        </ul>
      ) : null}

      <div className="grid gap-3 md:grid-cols-2">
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
      </div>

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

      {data.http.length > 0 ? (
        <div className="grid gap-3 md:grid-cols-2">
          {data.http.map((probe) => (
            <HttpCard key={probe.url} probe={probe} />
          ))}
        </div>
      ) : null}

      <p className="text-[11px] text-(--color-muted)">
        inspected {relativeTime(data.inspectedAt)} ago
      </p>
    </div>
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
    <Card title={`http ${defang(stripScheme(probe.url))}`}>
      <Field label="status" value={probe.status === null ? '—' : String(probe.status)} valueClass={statusTone} />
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

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0 rounded border border-(--color-line) bg-(--color-panel) p-3">
      <h3 className="mb-2 text-[11px] uppercase tracking-wider text-(--color-muted)">{title}</h3>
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

function Signal({
  label,
  tone,
}: {
  label: string;
  tone: 'danger' | 'warn' | 'info' | 'muted';
}) {
  const toneClass = {
    danger: 'border-(--color-danger)/50 bg-(--color-danger)/10 text-(--color-danger)',
    warn: 'border-(--color-warn)/50 bg-(--color-warn)/10 text-(--color-warn)',
    info: 'border-(--color-info)/50 bg-(--color-info)/10 text-(--color-info)',
    muted: 'border-(--color-line) text-(--color-muted)',
  }[tone];

  return <span className={`rounded border px-2 py-0.5 text-[11px] ${toneClass}`}>{label}</span>;
}
