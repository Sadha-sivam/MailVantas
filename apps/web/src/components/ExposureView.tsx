'use client';

import React from 'react';
import { ComprehensiveIncidentRecord } from '@/lib/api/types';

interface ExposureViewProps {
  incidents?: ComprehensiveIncidentRecord[];
  selectedIncidentId?: string | null;
}

interface ExposureSignal {
  id: string;
  incident: ComprehensiveIncidentRecord;
  label: string;
  value: string;
  source: string;
  status: string;
  timestamp: string;
  kind: 'indicator' | 'assessment';
}

interface IndicatorGroup {
  key: string;
  category: string;
  display: string;
  items: ExposureSignal[];
}

function cleanText(value: unknown): string {
  if (value === null || value === undefined) return '';
  return String(value).trim();
}

function isPlaceholder(value: string): boolean {
  return !value || /^(unknown|unavailable|n\/a|none|null|undefined|not available)$/i.test(value);
}

function humanizeType(value: string): string {
  const normalized = value.toLowerCase().replace(/[_-]+/g, ' ').trim();

  if (/url.*normal|normal.*url/.test(normalized)) return 'Extracted URL';
  if (/url.*reputation|reputation.*url/.test(normalized)) return 'URL reputation assessment';
  if (/domain/.test(normalized)) return 'Domain';
  if (/\bip\b/.test(normalized)) return 'IP address';
  if (/dns/.test(normalized)) return 'DNS indicator';
  if (/attachment|file/.test(normalized)) return 'Attachment';
  if (/identity|mailbox|recipient/.test(normalized)) return 'Targeted identity';
  if (/cve/.test(normalized)) return 'CVE reference';

  return normalized.replace(/\b\w/g, (letter) => letter.toUpperCase()) || 'Indicator';
}

function getCategory(label: string): string {
  if (/url|link/i.test(label)) return 'URLs';
  if (/domain|ip|dns/i.test(label)) return 'Domains and network indicators';
  if (/attachment|file/i.test(label)) return 'Attachments';
  return 'Other recorded indicators';
}

function normalizeIndicator(value: string, label: string): { key: string; display: string } {
  if (/url|link/i.test(label)) {
    try {
      const parsed = new URL(value);
      const pathname = parsed.pathname.replace(/\/+$/, '');
      const normalizedPath = pathname === '' ? '' : pathname;
      const display = `${parsed.hostname}${normalizedPath}`;
      return {
        key: `url:${parsed.hostname.toLowerCase()}${normalizedPath.toLowerCase()}`,
        display,
      };
    } catch {
      // Keep malformed or non-standard URL values visible without pretending
      // that they were successfully parsed.
    }
  }

  const normalized = value.toLowerCase().replace(/\s+/g, ' ').trim();
  return {
    key: `${getCategory(label).toLowerCase()}:${normalized}`,
    display: value,
  };
}

function formatStatus(status: string): string {
  if (!status) return 'Not recorded';
  return status.replace(/[_-]+/g, ' ').toLowerCase()
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function ExposureView({
  incidents = [],
  selectedIncidentId = null,
}: ExposureViewProps) {
  const [scope, setScope] = React.useState<'selected' | 'all'>(
    selectedIncidentId ? 'selected' : 'all',
  );

  React.useEffect(() => {
    setScope(selectedIncidentId ? 'selected' : 'all');
  }, [selectedIncidentId]);

  const scopedIncidents = React.useMemo(
    () =>
      scope === 'selected' && selectedIncidentId
        ? incidents.filter((incident) => incident.incident_id === selectedIncidentId)
        : incidents,
    [incidents, scope, selectedIncidentId],
  );

  const signals = React.useMemo<ExposureSignal[]>(() => {
    const result: ExposureSignal[] = [];

    scopedIncidents.forEach((incident) => {
      if (incident.cve && incident.cve !== 'N/A') {
        result.push({
          id: `incident-cve-${incident.incident_id}`,
          incident,
          label: 'CVE reference',
          value: cleanText(incident.cve),
          source: 'Incident record',
          status: 'Recorded',
          timestamp: '',
          kind: 'indicator',
        });
      }

      if (incident.exposure_status && incident.exposure_status !== 'N/A') {
        result.push({
          id: `incident-exposure-${incident.incident_id}`,
          incident,
          label: 'Exposure status',
          value: cleanText(incident.exposure_status),
          source: 'Incident record',
          status: cleanText(incident.exposure_status),
          timestamp: '',
          kind: 'assessment',
        });
      }

      (incident.evidence_items || []).forEach((evidence) => {
        const type = cleanText(evidence.type);
        const typeLower = type.toLowerCase();

        if (!/url|link|domain|ip|dns|attachment|file|identity|mailbox|recipient/.test(typeLower)) {
          return;
        }

        const value = cleanText(evidence.value);
        const isReputationAssessment = /reputation/i.test(typeLower);

        // Reputation records describe a check, not necessarily an indicator.
        // Keep them in the assessment section, even if no result was returned.
        if (isReputationAssessment) {
          result.push({
            id: evidence.evidence_id,
            incident,
            label: humanizeType(type),
            value: isPlaceholder(value) ? '' : value,
            source: cleanText(evidence.source) || 'Evidence record',
            status: cleanText(evidence.status),
            timestamp: cleanText(evidence.timestamp),
            kind: 'assessment',
          });
          return;
        }

        // Do not create empty indicator rows or treat placeholders as URLs.
        if (isPlaceholder(value)) return;

        result.push({
          id: evidence.evidence_id,
          incident,
          label: humanizeType(type),
          value,
          source: cleanText(evidence.source) || 'Evidence record',
          status: cleanText(evidence.status),
          timestamp: cleanText(evidence.timestamp),
          kind: 'indicator',
        });
      });
    });

    return result;
  }, [scopedIncidents]);

  const indicatorGroups = React.useMemo<IndicatorGroup[]>(() => {
    const grouped = new Map<string, IndicatorGroup>();

    signals
      .filter((signal) => signal.kind === 'indicator')
      .forEach((signal) => {
        const normalized = normalizeIndicator(signal.value, signal.label);
        const category = getCategory(signal.label);
        const key = normalized.key;

        const existing = grouped.get(key);

        if (existing) {
          existing.items.push(signal);
        } else {
          grouped.set(key, {
            key,
            category,
            display: normalized.display,
            items: [signal],
          });
        }
      });

    return Array.from(grouped.values()).sort((a, b) =>
      a.category.localeCompare(b.category),
    );
  }, [signals]);

  const groupedByCategory = React.useMemo(() => {
    const categories = [
      'URLs',
      'Domains and network indicators',
      'Attachments',
      'Other recorded indicators',
    ];

    return categories
      .map((category) => ({
        title: category,
        items: indicatorGroups.filter((group) => group.category === category),
      }))
      .filter((group) => group.items.length > 0);
  }, [indicatorGroups]);

  const assessments = React.useMemo(
    () => signals.filter((signal) => signal.kind === 'assessment'),
    [signals],
  );

  const targetedIdentities = React.useMemo(() => {
    const rows = new Map<
      string,
      { identity: string; incidentIds: string[]; severities: string[] }
    >();

    scopedIncidents.forEach((incident) => {
      const identity = cleanText(incident.target_identity || incident.recipient);

      if (isPlaceholder(identity)) return;

      const existing = rows.get(identity) || {
        identity,
        incidentIds: [],
        severities: [],
      };

      if (!existing.incidentIds.includes(incident.incident_id)) {
        existing.incidentIds.push(incident.incident_id);
      }

      if (incident.severity && !existing.severities.includes(incident.severity)) {
        existing.severities.push(incident.severity);
      }

      rows.set(identity, existing);
    });

    return Array.from(rows.values());
  }, [scopedIncidents]);

  const observationCount = signals.filter(
    (signal) => signal.kind === 'indicator',
  ).length;

  return (
    <div className="bg-white border border-[#e7e9ee] rounded-xl p-6 shadow-sm space-y-5 font-sans">
      <div>
        <h3 className="text-sm font-bold tracking-wider text-[#111318] font-mono uppercase">
          Exposure Intelligence
        </h3>
        <p className="text-xs text-[#737986] mt-1">
          Evidence-linked indicators and assessment records found in investigated
          emails. This is not a continuous infrastructure scan.
        </p>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setScope('selected')}
            disabled={!selectedIncidentId}
            className={`rounded-lg px-3 py-2 text-[11px] font-semibold disabled:cursor-not-allowed disabled:opacity-40 ${
              scope === 'selected'
                ? 'bg-slate-900 text-white'
                : 'border border-slate-200 text-slate-600'
            }`}
          >
            Selected email only
          </button>

          <button
            type="button"
            onClick={() => setScope('all')}
            className={`rounded-lg px-3 py-2 text-[11px] font-semibold ${
              scope === 'all'
                ? 'bg-slate-900 text-white'
                : 'border border-slate-200 text-slate-600'
            }`}
          >
            All investigated emails
          </button>

          <span className="text-[10px] text-slate-500">
            {scope === 'selected' && selectedIncidentId
              ? `Scope: ${selectedIncidentId}`
              : 'Scope: full retained incident set'}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="rounded-lg border border-[#e7e9ee] bg-[#fafbfc] p-4">
          <div className="text-[10px] uppercase tracking-wide text-[#737986]">
            Investigations in current scope
          </div>
          <div className="mt-2 text-2xl font-bold text-[#111318]">
            {scopedIncidents.length}
          </div>
        </div>

        <div className="rounded-lg border border-[#e7e9ee] bg-[#fafbfc] p-4">
          <div className="text-[10px] uppercase tracking-wide text-[#737986]">
            Unique indicators
          </div>
          <div className="mt-2 text-2xl font-bold text-[#111318]">
            {indicatorGroups.length}
          </div>
          <div className="mt-1 text-[10px] text-[#737986]">
            {observationCount} indicator observations before grouping
          </div>
        </div>

        <div className="rounded-lg border border-[#e7e9ee] bg-[#fafbfc] p-4">
          <div className="text-[10px] uppercase tracking-wide text-[#737986]">
            Assessment records
          </div>
          <div className="mt-2 text-2xl font-bold text-[#111318]">
            {assessments.length}
          </div>
          <div className="mt-1 text-[10px] text-[#737986]">
            Separate from observed indicators
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-amber-200 bg-amber-50 p-4">
        <div className="text-xs font-semibold text-amber-900">
          Domain infrastructure is not assessed
        </div>
        <p className="mt-1 text-xs leading-relaxed text-amber-800">
          Mailbox connection alone does not establish ownership of a sender
          domain or provide DNS and mail-server configuration access. SPF,
          DKIM, DMARC, MX, MTA-STS and TLS-RPT checks require an explicitly
          authorized domain-assessment integration.
        </p>
      </div>

      <section className="space-y-2">
        <div>
          <h4 className="text-xs font-bold uppercase tracking-wide text-[#737986]">
            Targeted identities
          </h4>
          <p className="text-[11px] text-[#737986] mt-1">
            Recipients recorded in investigated messages. Targeting alone does
            not prove a link was clicked, credentials were entered, or an
            account was compromised.
          </p>
        </div>

        {targetedIdentities.length === 0 ? (
          <div className="rounded-lg border border-dashed border-[#d9dde5] p-5 text-center text-xs text-[#737986]">
            No target identity is recorded in the current scope.
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-[#e7e9ee]">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#fafbfc] text-[10px] uppercase text-[#737986]">
                <tr>
                  <th className="p-3">Targeted mailbox</th>
                  <th className="p-3">Linked incidents</th>
                  <th className="p-3">Recorded severities</th>
                  <th className="p-3">Exposure conclusion</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e7e9ee]">
                {targetedIdentities.map((row) => (
                  <tr key={row.identity}>
                    <td className="p-3 font-mono">{row.identity}</td>
                    <td className="p-3">{row.incidentIds.length}</td>
                    <td className="p-3">
                      {row.severities.join(', ') || 'Not recorded'}
                    </td>
                    <td className="p-3 text-amber-700">
                      Targeted — interaction/compromise not established
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="space-y-4">
        <div>
          <h4 className="text-xs font-bold uppercase tracking-wide text-[#737986]">
            Observed indicators
          </h4>
          <p className="mt-1 text-[10px] text-[#737986]">
            Repeated indicators are grouped for readability. Expand a row to
            inspect every retained observation and its source email. Observed
            does not mean malicious, reputation-checked, clicked, or compromised.
          </p>
        </div>

        {groupedByCategory.length === 0 ? (
          <div className="rounded-lg border border-dashed border-[#d9dde5] p-6 text-center text-xs text-[#737986]">
            No supported indicator values are recorded in this scope.
          </div>
        ) : (
          groupedByCategory.map((category) => (
            <div key={category.title} className="space-y-2">
              <div className="flex items-center justify-between">
                <h5 className="text-xs font-bold text-[#20232a]">
                  {category.title}
                </h5>
                <span className="text-[10px] text-[#737986]">
                  {category.items.length} unique indicator(s)
                </span>
              </div>

              <div className="overflow-x-auto rounded-lg border border-[#e7e9ee]">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#fafbfc] text-[10px] uppercase text-[#737986]">
                    <tr>
                      <th className="p-3">Indicator</th>
                      <th className="p-3">Evidence type</th>
                      <th className="p-3">Observations</th>
                      <th className="p-3">Source email / incident</th>
                    </tr>
                  </thead>

                  <tbody className="divide-y divide-[#e7e9ee]">
                    {category.items.map((group) => {
                      const first = group.items[0];
                      const relatedIncidents = Array.from(
                        new Map(
                          group.items.map((item) => [
                            item.incident.incident_id,
                            item.incident,
                          ]),
                        ).values(),
                      );

                      return (
                        <tr key={group.key}>
                          <td className="p-3 align-top font-mono text-[#111318] break-all">
                            <div>{group.display}</div>
                            {group.items.some((item) => item.value !== group.display) && (
                              <details className="mt-2 font-sans">
                                <summary className="cursor-pointer text-[10px] text-blue-700">
                                  View original values and evidence
                                </summary>
                                <div className="mt-2 space-y-3">
                                  {group.items.map((item) => (
                                    <div
                                      key={`${item.id}-${item.incident.incident_id}`}
                                      className="rounded-md bg-slate-50 p-2"
                                    >
                                      <div className="break-all text-[10px] text-slate-700">
                                        {item.value}
                                      </div>
                                      <div className="mt-1 text-[10px] text-slate-500">
                                        Evidence ID: {item.id}
                                      </div>
                                    </div>
                                  ))}
                                </div>
                              </details>
                            )}
                          </td>

                          <td className="p-3 align-top text-[#505660]">
                            {Array.from(
                              new Set(group.items.map((item) => item.label)),
                            ).join(', ')}
                            <div className="mt-1 text-[10px] text-amber-700">
                              Observed · reputation not implied
                            </div>
                          </td>

                          <td className="p-3 align-top text-[#505660]">
                            <span className="font-semibold">
                              {group.items.length}
                            </span>
                            <details className="mt-1">
                              <summary className="cursor-pointer text-[10px] text-blue-700">
                                Evidence details
                              </summary>
                              <div className="mt-2 space-y-2">
                                {group.items.map((item) => (
                                  <div
                                    key={`${item.id}-${item.incident.incident_id}`}
                                    className="rounded-md bg-slate-50 p-2 text-[10px]"
                                  >
                                    <div>Evidence ID: {item.id}</div>
                                    <div>Source: {item.source}</div>
                                    <div>Status: {formatStatus(item.status)}</div>
                                    <div>Timestamp: {item.timestamp || 'Not recorded'}</div>
                                  </div>
                                ))}
                              </div>
                            </details>
                          </td>

                          <td className="p-3 align-top text-[#505660]">
                            {relatedIncidents.map((incident) => (
                              <div
                                key={incident.incident_id}
                                className="mb-2 last:mb-0"
                              >
                                <div className="font-semibold">
                                  {incident.subject || incident.title || 'Untitled email'}
                                </div>
                                <div className="mt-1 text-[10px] text-[#737986]">
                                  {incident.sender || 'Unknown sender'}
                                </div>
                                <div className="text-[10px] text-[#737986]">
                                  {incident.incident_id} · {incident.severity}
                                </div>
                              </div>
                            ))}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          ))
        )}
      </section>

      <section className="space-y-2">
        <div>
          <h4 className="text-xs font-bold uppercase tracking-wide text-[#737986]">
            Assessment records
          </h4>
          <p className="mt-1 text-[10px] text-[#737986]">
            Assessment attempts and recorded results are shown separately.
            An unavailable result is not evidence that an indicator is safe or malicious.
          </p>
        </div>

        {assessments.length === 0 ? (
          <div className="rounded-lg border border-dashed border-[#d9dde5] p-4 text-center text-xs text-[#737986]">
            No separate assessment records are available in this scope.
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-[#e7e9ee]">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#fafbfc] text-[10px] uppercase text-[#737986]">
                <tr>
                  <th className="p-3">Assessment</th>
                  <th className="p-3">Recorded result</th>
                  <th className="p-3">Status</th>
                  <th className="p-3">Source / incident</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e7e9ee]">
                {assessments.map((item) => (
                  <tr key={`${item.id}-${item.incident.incident_id}`}>
                    <td className="p-3">{item.label}</td>
                    <td className="p-3">
                      {item.value || 'No result returned'}
                    </td>
                    <td className="p-3">
                      {formatStatus(item.status)}
                    </td>
                    <td className="p-3">
                      <div>{item.source}</div>
                      <div className="mt-1 text-[10px] text-[#737986]">
                        {item.incident.subject || item.incident.title || 'Untitled email'}
                      </div>
                      <div className="text-[10px] text-[#737986]">
                        {item.incident.incident_id}
                      </div>
                      <div className="text-[10px] text-[#737986]">
                        Evidence ID: {item.id}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
