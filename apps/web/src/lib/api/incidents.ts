import { apiClient } from './client';
import {
  ComprehensiveIncidentRecord,
  SystemHealthResponse,
  TrustScore,
} from './types';

export interface ListIncidentsOptions {
  tenantId?: string;
}

export interface ContextComparisonCheck {
  field: string;
  status: 'NEW' | 'SEEN_BEFORE' | 'NOT_COMPARABLE' | string;
  current: string;
  previous: string;
}

export interface ContextComparisonChange {
  type: string;
  title: string;
  detail: string;
  evidence: string;
}

export interface SenderContextComparison {
  status: 'UNAVAILABLE' | 'NO_HISTORY' | 'CHANGES_FOUND' | 'NO_NEW_DIFFERENCES' | 'LIMITED_COMPARISON' | string;
  history_count: number;
  history_scope: string;
  last_seen?: string;
  message: string;
  checks: ContextComparisonCheck[];
  changes: ContextComparisonChange[];
  limitations: string[];
}

export async function getIncidentContext(incidentId: string): Promise<SenderContextComparison> {
  return apiClient<SenderContextComparison>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/context`, {
    method: 'GET',
  });
}

export async function listIncidents(options: ListIncidentsOptions = {}): Promise<ComprehensiveIncidentRecord[]> {
  return apiClient<ComprehensiveIncidentRecord[]>('/api/v1/incidents', {
    tenantId: options.tenantId,
    method: 'GET',
  });
}

export async function deleteIncident(
  incidentId: string,
  tenantId?: string
): Promise<{ incident_id: string; deleted: boolean }> {
  return apiClient<{ incident_id: string; deleted: boolean }>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}`,
    {
      method: 'DELETE',
      tenantId,
    }
  );
}

export async function getIncident(
  incidentId: string,
  options: { tenantId?: string } = {}
): Promise<ComprehensiveIncidentRecord> {
  return apiClient<ComprehensiveIncidentRecord>(`/api/v1/incidents/${encodeURIComponent(incidentId)}`, {
    tenantId: options.tenantId,
    method: 'GET',
  });
}

/** Starts a background investigation; follow it with subscribeInvestigationEvents(incident_id). */
export async function startInvestigation(
  file: File | Blob,
  filename?: string
): Promise<{ incident_id: string; status: string; events: string }> {
  const formData = new FormData();
  formData.append('file', file, filename || (file instanceof File ? file.name : 'message.eml'));
  return apiClient<{ incident_id: string; status: string; events: string }>('/api/v1/investigations', {
    method: 'POST',
    body: formData,
    headers: {},
  });
}

export async function investigateEmail(
  file: File | Blob,
  filename?: string,
  tenantId?: string
): Promise<ComprehensiveIncidentRecord> {
  const formData = new FormData();
  formData.append('file', file, filename || (file instanceof File ? file.name : 'message.eml'));

  return apiClient<ComprehensiveIncidentRecord>('/api/v1/investigate', {
    method: 'POST',
    tenantId,
    body: formData,
    // Do not set Content-Type header so browser automatically sets multipart/form-data boundary
    headers: {},
  });
}

export async function reanalyzeIncident(
  incidentId: string,
  tenantId?: string
): Promise<ComprehensiveIncidentRecord> {
  const started = await apiClient<{ job_id: string; status: string }>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}/reanalyze`,
    { method: 'POST', tenantId }
  );
  if (!started.job_id) throw new Error('MailVantas did not return a re-analysis job ID.');

  const deadline = Date.now() + 10 * 60 * 1000;
  while (Date.now() < deadline) {
    await new Promise((resolve) => window.setTimeout(resolve, 1500));
    const job = await apiClient<{
      job_id: string; status: 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED';
      new_incident_id?: string | null; error?: string | null;
    }>(`/api/v1/incidents/reanalysis-jobs/${encodeURIComponent(started.job_id)}`, {
      method: 'GET', tenantId,
    });
    if (job.status === 'COMPLETED' && job.new_incident_id) {
      return getIncident(job.new_incident_id, { tenantId });
    }
    if (job.status === 'FAILED') {
      throw new Error(job.error || 'The email re-analysis failed. Check the MailVantas server logs.');
    }
  }
  throw new Error('Re-analysis is still running in the background. Refresh the incident list and check again shortly.');
}

export async function replayInvestigation(incidentId: string, tenantId?: string): Promise<unknown[]> {
  return apiClient<unknown[]>(`/api/v1/investigations/${encodeURIComponent(incidentId)}/replay`, {
    method: 'POST',
    tenantId,
  });
}

export async function getSystemHealth(): Promise<SystemHealthResponse> {
  return apiClient<SystemHealthResponse>('/api/v1/system-health', {
    method: 'GET',
  });
}

export async function getTrustScore(): Promise<TrustScore> {
  return apiClient<TrustScore>('/api/v1/trust-score', {
    method: 'GET',
  });
}

export async function getPlatformMode(): Promise<{ mode: string }> {
  return apiClient<{ mode: string }>('/api/v1/mode', {
    method: 'GET',
  });
}

export interface GmailMailboxStatus {
  status: 'CONNECTED' | 'NOT_CONNECTED';
  provider: 'gmail';
  email_address?: string;
  last_sync_at?: string;
  processed_message_count?: number;
  monitoring?: boolean;
  sync_mode?: 'HISTORY' | 'INITIAL_SYNC_PENDING';
  revocation_pending?: boolean;
}

export async function getGmailMailboxStatus(): Promise<GmailMailboxStatus> {
  return apiClient<GmailMailboxStatus>('/api/v1/mailboxes/gmail', { method: 'GET' });
}

export async function createGmailAuthorization(): Promise<{ authorization_url: string; expires_in: string }> {
  return apiClient<{ authorization_url: string; expires_in: string }>('/api/v1/mailboxes/gmail/connect', { method: 'POST' });
}

export async function syncGmailMailbox(): Promise<{ status: string; listed: number; ingested: number; skipped: number }> {
  return apiClient<{ status: string; listed: number; ingested: number; skipped: number }>('/api/v1/mailboxes/gmail/sync', {
    method: 'POST',
    body: JSON.stringify({ max_results: 100, query: 'in:inbox' }),
    headers: { 'Content-Type': 'application/json' },
    // Initial sync can investigate up to 100 messages sequentially; allow the
    // backend enough time to finish rather than aborting a valid long-running sync.
    timeoutMs: 600000,
  });
}


export interface IntegrationStatusRecord {
  integration_id?: string;
  name?: string;
  provider?: string;
  status?: string;
  enabled?: boolean;
  configured?: boolean;
  last_checked?: string;
  last_success_at?: string | null;
  detail?: string;
  [key: string]: unknown;
}

export async function getIntegrationStatuses(): Promise<IntegrationStatusRecord[]> {
  return apiClient<IntegrationStatusRecord[]>('/api/v1/integrations', { method: 'GET' });
}

export async function getAuditLogEntries(): Promise<Record<string, unknown>[]> {
  return apiClient<Record<string, unknown>[]>('/api/v1/audit-logs', { method: 'GET' });
}
