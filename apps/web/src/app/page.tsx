'use client';

import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import {
  ComprehensiveIncidentRecord,
  AgentLifecycleEvent,
  PendingApproval,
  SystemHealthResponse,
  TrustScore,
  SeverityLevel,
} from '@/lib/api/types';
import {
  listIncidents,
  deleteIncident,
  getIncident,
  startInvestigation,
  getSystemHealth,
  getTrustScore,
  getPlatformMode,
  getGmailMailboxStatus,
  createGmailAuthorization,
  syncGmailMailbox,
  reanalyzeIncident,
  getIntegrationStatuses,
  getAuditLogEntries,
  type IntegrationStatusRecord,
  type GmailMailboxStatus,
} from '@/lib/api/incidents';
import { subscribeInvestigationEvents } from '@/lib/api/events';
import { PixelAgents, moodFromEvent } from '@/components/PixelAgents';
import { getAuthToken, setAuthToken, getTokenTenant, clearAuthToken } from '@/lib/api/client';
import { AgentLiveStreamVisualizer } from '@/components/AgentLiveStreamVisualizer';
import { AttackGraphVisualizer } from '@/components/AttackGraphVisualizer';
import { IncidentDetailModal } from '@/components/IncidentDetailModal';
import { HumanApprovalModal } from '@/components/HumanApprovalModal';
import { ExposureView } from '@/components/ExposureView';
import { SelectedEmailContext } from '@/components/SelectedEmailContext';

function getErrorMessage(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isRiskLevel(value: unknown): value is PendingApproval['risk_level'] {
  return value === 'LOW' || value === 'MEDIUM' || value === 'HIGH' || value === 'CRITICAL';
}

type DashboardPageProps = { initialNav?: 'overview' | 'stream' | 'triage' | 'senders' | 'graph' | 'surface' | 'governance' };

export default function DashboardPage({ initialNav = 'overview' }: DashboardPageProps) {
  const localAccessMode = process.env.NEXT_PUBLIC_MAILVANTAS_ACCESS_MODE === 'local';
  const localTenantId = process.env.NEXT_PUBLIC_DEFAULT_TENANT_ID || 'tenant-dev';
  const [activeNav, setActiveNav] = useState<'overview' | 'stream' | 'triage' | 'senders' | 'graph' | 'surface' | 'governance'>(initialNav);
  const [governanceTab, setGovernanceTab] = useState<'trust' | 'integrations' | 'audit'>('trust');
  const [detailModalOpen, setDetailModalOpen] = useState(false);
  
  // Authoritative State from Backend
  const [incidentList, setIncidentList] = useState<ComprehensiveIncidentRecord[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<ComprehensiveIncidentRecord | null>(null);
  const selectionRequestRef = useRef(0);
  const activeStreamingIncidentRef = useRef<string | null>(null);
  const [activeInvestigationId, setActiveInvestigationId] = useState<string | null>(null);
  const [activeProposal, setActiveProposal] = useState<(PendingApproval & { target_identity?: string; incident_id?: string }) | null>(null);
  const [approvalModalOpen, setApprovalModalOpen] = useState(false);
  const [systemHealth, setSystemHealth] = useState<SystemHealthResponse | null>(null);
  const [trustScore, setTrustScore] = useState<TrustScore | null>(null);
  const [platformMode, setPlatformMode] = useState<string>('PRODUCTION');
  const [gmailStatus, setGmailStatus] = useState<GmailMailboxStatus | null>(null);
  const [gmailBusy, setGmailBusy] = useState(false);
  const [gmailMessage, setGmailMessage] = useState<string | null>(null);
  const [integrationStatuses, setIntegrationStatuses] = useState<IntegrationStatusRecord[]>([]);
  const [auditEntries, setAuditEntries] = useState<Record<string, unknown>[]>([]);
  const [governanceLoadError, setGovernanceLoadError] = useState<string | null>(null);

  // Loading & Error States
  const [loading, setLoading] = useState<boolean>(true);
  const [deletingIncidentId, setDeletingIncidentId] = useState<string | null>(null);
  const [backendError, setBackendError] = useState<string | null>(null);
  const [tenantId, setTenantId] = useState<string>(localAccessMode ? localTenantId : '');

  // Search & Filtering
  const [searchFilter, setSearchFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'>('ALL');

  // Live SSE Stream Events
  const [events, setEvents] = useState<AgentLifecycleEvent[]>([]);
  const [isStreaming, setIsStreaming] = useState<boolean>(false);
  const [activeStreamingIncidentId, setActiveStreamingIncidentId] = useState<string | null>(null);
  const [uploadLoading, setUploadLoading] = useState<boolean>(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const sseUnsubscribeRef = useRef<(() => void) | null>(null);

  const [tokenInput, setTokenInput] = useState<string>('');
  const [showAuthModal, setShowAuthModal] = useState<boolean>(false);

  // Sync browser storage after the initial render.
  useEffect(() => {
    const timer = window.setTimeout(() => {
      if (localAccessMode) {
        clearAuthToken();
        setTenantId(localTenantId);
        setTokenInput('');
        return;
      }
      const stored = getAuthToken();
      if (stored) {
        setTokenInput(stored);
        setTenantId(getTokenTenant(stored) || '');
      }
    }, 0);
    return () => window.clearTimeout(timer);
  }, [localAccessMode, localTenantId]);

  const refreshGmailStatus = useCallback(async () => {
    try { setGmailStatus(await getGmailMailboxStatus()); }
    catch (error) { console.warn('Gmail status unavailable:', error); }
  }, []);

  const handleConnectGmail = async () => {
    try {
      setGmailBusy(true); setGmailMessage(null);
      const result = await createGmailAuthorization();
      window.open(result.authorization_url, '_blank', 'noopener,noreferrer');
      setGmailMessage('Google authorization opened in a new tab. Complete consent, then refresh Gmail status.');
    } catch (error) { setGmailMessage(getErrorMessage(error, 'Could not start Gmail connection')); }
    finally { setGmailBusy(false); }
  };

  const handleSyncGmail = async () => {
    try {
      setGmailBusy(true); setGmailMessage(null);
      const result = await syncGmailMailbox();
      setGmailMessage(`Gmail sync complete: ${result.ingested} new email(s) analysed, ${result.skipped} skipped.`);
      await Promise.all([refreshGmailStatus(), refreshLedger()]);
    } catch (error) {
      const message = getErrorMessage(error, 'Gmail sync failed');
      setGmailMessage(message.toLowerCase().includes('timed out')
        ? 'Sync request timed out. The server may still be processing; refresh Gmail status and the investigation list before retrying.'
        : `Gmail sync failed: ${message}`);
    }
    finally { setGmailBusy(false); }
  };

  useEffect(() => { void refreshGmailStatus(); }, [refreshGmailStatus, tenantId]);

  // Keep mailbox monitoring state visible as the backend completes its initial
  // import and continues reconciling Gmail History API changes.
  useEffect(() => {
    if (!tenantId || gmailStatus?.status !== 'CONNECTED') return;
    const interval = window.setInterval(() => { void refreshGmailStatus(); }, 30_000);
    return () => window.clearInterval(interval);
  }, [gmailStatus?.status, refreshGmailStatus, tenantId]);

  // Governance and SIEM panels are populated only from backend integration/audit APIs.
  useEffect(() => {
    let active = true;
    Promise.allSettled([getIntegrationStatuses(), getAuditLogEntries()]).then(([integrations, audit]) => {
      if (!active) return;
      if (integrations.status === 'fulfilled') setIntegrationStatuses(integrations.value || []);
      if (audit.status === 'fulfilled') setAuditEntries(audit.value || []);
      const failures = [integrations, audit].filter((result) => result.status === 'rejected');
      setGovernanceLoadError(failures.length ? 'Some governance records could not be loaded from the backend.' : null);
    });
    return () => { active = false; };
  }, [tenantId]);


  // Fetch initial ledger and backend health
  const refreshLedger = useCallback(async () => {
    try {
      setLoading(true);
      setBackendError(null);
      const [incidents, health, trust, mode] = await Promise.allSettled([
        listIncidents({ tenantId }),
        getSystemHealth(),
        getTrustScore(),
        getPlatformMode(),
      ]);

      if (incidents.status === 'fulfilled') {
        setIncidentList(incidents.value || []);
      } else {
        const errMsg = incidents.reason?.message || 'Failed to connect to backend server at http://localhost:8000';
        setIncidentList([]);
        throw new Error(errMsg);
      }

      if (health.status === 'fulfilled') setSystemHealth(health.value);
      if (trust.status === 'fulfilled') setTrustScore(trust.value);
      if (mode.status === 'fulfilled') setPlatformMode(mode.value.mode);
    } catch (err: unknown) {
      console.error('Error fetching incident ledger:', err);
      setBackendError(getErrorMessage(err, 'Unable to communicate with MailVantas API'));
    } finally {
      setLoading(false);
    }
  }, [tenantId]);

  const handleDeleteIncident = async (
    event: React.MouseEvent<HTMLButtonElement>,
    incidentId: string
  ) => {
    console.log('[DELETE] Button clicked:', incidentId);
    event.stopPropagation();


    try {
      setDeletingIncidentId(incidentId);
      setBackendError(null);
      await deleteIncident(incidentId);

      if (selectedIncident?.incident_id === incidentId) {
        setSelectedIncident(null);
        setDetailModalOpen(false);
        setActiveInvestigationId(null);
        setEvents([]);
      }

      await refreshLedger();
    } catch (error: unknown) {
      console.error('Failed to delete incident:', error);
      setBackendError(getErrorMessage(error, 'Failed to delete incident'));
    } finally {
      setDeletingIncidentId(null);
    }
  };

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void refreshLedger();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [refreshLedger]);

  // Keep the SOC ledger in sync with background mailbox ingestion without
  // requiring the analyst to press Refresh Ledger after every Gmail sync.
  useEffect(() => {
    if (!tenantId) return;
    let active = true;
    const pollIncidents = async () => {
      try {
        const latest = await listIncidents({ tenantId });
        if (active) setIncidentList(latest || []);
      } catch (error) {
        console.warn('Background incident refresh failed:', error);
      }
    };
    const interval = window.setInterval(() => { void pollIncidents(); }, 15_000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [tenantId]);

  // Clean up SSE connection on unmount
  useEffect(() => {
    return () => {
      if (sseUnsubscribeRef.current) {
        sseUnsubscribeRef.current();
      }
    };
  }, []);

  // Subscribe to live SSE events for a specific investigation
  const subscribeToIncidentStream = useCallback((incidentId: string) => {
    if (sseUnsubscribeRef.current) {
      sseUnsubscribeRef.current();
      sseUnsubscribeRef.current = null;
    }

    setIsStreaming(true);
    setActiveStreamingIncidentId(incidentId);
    activeStreamingIncidentRef.current = incidentId;

    const unsubscribe = subscribeInvestigationEvents(incidentId, {
      onOpen: () => {
        setIsStreaming(true);
      },
      onEvent: (event) => {
        if (activeStreamingIncidentRef.current !== incidentId) return;
        setEvents((prev) => [...prev, event]);
        if (event.event_type === 'agent.failed') {
          setBackendError(event.message);
        }
        if (
          event.event_type === 'agent.proposal.created' &&
          typeof event.data?.approval_token === 'string'
        ) {
          const data = event.data;
          const approvalToken = data.approval_token;
          if (typeof approvalToken !== 'string') return;

          const parameters = isRecord(data.parameters) ? data.parameters : {};

          setActiveProposal({
            approval_token: approvalToken,
            tool_name:
              typeof data.tool_name === 'string'
                ? data.tool_name
                : event.tool || 'quarantine_email',
            risk_level: isRiskLevel(data.risk_level) ? data.risk_level : 'HIGH',
            parameters,
            reasoning: event.message,
            target_identity:
              typeof data.target_identity === 'string' ? data.target_identity : undefined,
            incident_id: incidentId,
          });
          setApprovalModalOpen(true);
        }
      },
      onError: (err) => {
        console.warn('SSE stream notice:', err);
      },
      onClose: async () => {
        setIsStreaming(false);
        if (activeStreamingIncidentRef.current === incidentId) activeStreamingIncidentRef.current = null;
        refreshLedger();
        try {
          const finished = await getIncident(incidentId, { tenantId });
          setIncidentList((current) => current.map((item) => item.incident_id === incidentId ? finished : item));
          setSelectedIncident((current) => current?.incident_id === incidentId || current === null ? finished : current);
          setActiveInvestigationId((current) => current === incidentId || current === null ? incidentId : current);
        } catch {
          // A failed investigation has no incident record; the stream already showed agent.failed.
        }
      },
    });

    sseUnsubscribeRef.current = unsubscribe;
  }, [refreshLedger, tenantId]);

  // Genuine EML File Upload Ingestion
  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    try {
      setUploadLoading(true);
      setBackendError(null);
      setEvents([]);
      setSelectedIncident(null);
      setActiveInvestigationId(null);
      setDetailModalOpen(false);
      setActiveNav('stream');

      // Start the investigation in the background and follow it live; proposals arrive as stream events.
      const started = await startInvestigation(file, file.name);
      subscribeToIncidentStream(started.incident_id);
    } catch (err: unknown) {
      console.error('File upload investigation failed:', err);
      setBackendError(`Investigation failed: ${getErrorMessage(err, 'Unknown error')}`);
    } finally {
      setUploadLoading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  // Keep the verdict cards and their drill-down lists backed by one classification.
  // Only the persisted verdict field is considered; severity is never used to infer a verdict.
  const verdictBuckets = useMemo(() => {
    const buckets: Record<'BENIGN' | 'SUSPICIOUS' | 'MALICIOUS' | 'INCONCLUSIVE', ComprehensiveIncidentRecord[]> = {
      BENIGN: [],
      SUSPICIOUS: [],
      MALICIOUS: [],
      INCONCLUSIVE: [],
    };

    incidentList.forEach((incident) => {
      const recordedVerdict = typeof incident.verdict === 'string'
        ? incident.verdict.trim().toUpperCase()
        : '';

      if (recordedVerdict === 'BENIGN' || recordedVerdict === 'NO_THREAT_FOUND') {
        buckets.BENIGN.push(incident);
      } else if (recordedVerdict === 'SUSPICIOUS') {
        buckets.SUSPICIOUS.push(incident);
      } else if (recordedVerdict === 'MALICIOUS') {
        buckets.MALICIOUS.push(incident);
      } else {
        // Missing, null, empty, INCONCLUSIVE, and unrecognized verdicts are unrecorded/inconclusive.
        buckets.INCONCLUSIVE.push(incident);
      }
    });

    return buckets;
  }, [incidentList]);

  const [selectedVerdict, setSelectedVerdict] = useState<keyof typeof verdictBuckets | null>(null);

  // Dynamically Computed Metrics directly from real incidents
  const metrics = useMemo(() => {
    const total = incidentList.length;
    const threats = incidentList.filter((i) => i.severity === 'CRITICAL' || i.severity === 'HIGH').length;
    const pendingApprovalCount = incidentList.reduce(
      (acc, curr) => acc + (curr.pending_approvals?.length || 0),
      0
    );
    const confidenceValues = incidentList
      .map((incident) => incident.confidence)
      .filter((value): value is number => typeof value === 'number' && Number.isFinite(value));
    const avgConfidence = confidenceValues.length > 0
      ? confidenceValues.reduce((sum, value) => sum + value, 0) / confidenceValues.length
      : null;

    return {
      totalAnalyzed: total.toLocaleString(),
      threatsCount: threats.toLocaleString(),
      pendingApprovals: pendingApprovalCount,
      confidenceRate: avgConfidence === null ? 'N/A' : `${(avgConfidence * 100).toFixed(1)}%`,
      confidenceSampleCount: confidenceValues.length,
      incompleteInvestigations: incidentList.filter((i) => i.verdict === 'INCONCLUSIVE' || String(i.threat_category || '').toLowerCase().includes('investigation incomplete')).length,
      verdictCounts: {
        BENIGN: verdictBuckets.BENIGN.length,
        SUSPICIOUS: verdictBuckets.SUSPICIOUS.length,
        MALICIOUS: verdictBuckets.MALICIOUS.length,
        INCONCLUSIVE: verdictBuckets.INCONCLUSIVE.length,
      },
      gmailCount: incidentList.filter((i) => String(i.source_provider || '').toLowerCase() === 'gmail').length,
      manualCount: incidentList.filter((i) => String(i.source_provider || '').toLowerCase() !== 'gmail').length,
    };
  }, [incidentList, verdictBuckets]);

  // Real Threat Categories Grouped from Database
  const threatCategories = useMemo(() => {
    const counts: Record<string, number> = {};
    incidentList.forEach((inc) => {
      const cat = inc.threat_category || 'General Anomaly';
      counts[cat] = (counts[cat] || 0) + 1;
    });

    const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    const max = entries[0]?.[1] || 1;

    return entries.slice(0, 5).map(([name, count]) => ({
      name,
      count: count.toString().padStart(2, '0'),
      progress: Math.min(100, Math.round((count / max) * 100)),
    }));
  }, [incidentList]);

  // Sender patterns are derived only from Gmail messages MailVantas has investigated.
  const senderPatterns = useMemo(() => {
    const groups = new Map<string, ComprehensiveIncidentRecord[]>();
    incidentList.filter((item) => String(item.source_provider || '').toLowerCase() === 'gmail').forEach((item) => {
      const sender = (item.sender || '').trim();
      if (!sender || sender.toLowerCase() === 'unknown') return;
      const key = sender.toLowerCase();
      groups.set(key, [...(groups.get(key) || []), item]);
    });
    return Array.from(groups.entries()).map(([key, messages]) => {
      const sorted = [...messages].sort((a, b) => String(b.created_at || b.timestamp || '').localeCompare(String(a.created_at || a.timestamp || '')));
      return {
        key,
        sender: sorted[0].sender,
        count: messages.length,
        highRisk: messages.filter((item) => item.severity === 'HIGH' || item.severity === 'CRITICAL').length,
        benign: messages.filter((item) => item.verdict === 'BENIGN').length,
        suspicious: messages.filter((item) => item.verdict === 'SUSPICIOUS' || item.verdict === 'MALICIOUS').length,
        inconclusive: messages.filter((item) => !item.verdict || item.verdict === 'INCONCLUSIVE').length,
        latest: sorted[0],
      };
    }).sort((a, b) => b.count - a.count || a.sender.localeCompare(b.sender));
  }, [incidentList]);

  // Filtered Incident Matrix
  const filteredIncidents = useMemo(() => {
    const receivedTime = (item: (typeof incidentList)[number]) => {
      const value = item.received_at || item.email_date || item.created_at || item.updated_at;
      const parsed = value ? Date.parse(value) : Number.NaN;
      return Number.isFinite(parsed) ? parsed : 0;
    };
    return [...incidentList].sort((a, b) => receivedTime(b) - receivedTime(a)).filter((item) => {
      const matchSearch =
        (item.sender || '').toLowerCase().includes(searchFilter.toLowerCase()) ||
        (item.subject || '').toLowerCase().includes(searchFilter.toLowerCase()) ||
        (item.incident_id || '').toLowerCase().includes(searchFilter.toLowerCase()) ||
        (item.threat_category || '').toLowerCase().includes(searchFilter.toLowerCase());

      const matchSeverity = severityFilter === 'ALL' || item.severity === severityFilter;
      return matchSearch && matchSeverity;
    });
  }, [incidentList, searchFilter, severityFilter]);

  // Keep the selected email context and all related evidence tied to one exact incident.
  const selectIncidentContext = async (incident: ComprehensiveIncidentRecord) => {
    const requestId = ++selectionRequestRef.current;
    setActiveInvestigationId(incident.incident_id);
    setSelectedIncident(incident);
    setActiveStreamingIncidentId(null);
    activeStreamingIncidentRef.current = null;
    setIsStreaming(false);
    setEvents([]);
    if (sseUnsubscribeRef.current) {
      sseUnsubscribeRef.current();
      sseUnsubscribeRef.current = null;
    }
    try {
      const detail = await getIncident(incident.incident_id, { tenantId });
      if (requestId !== selectionRequestRef.current) return;
      setSelectedIncident(detail);
      // Always replace the timeline, including with an empty array, to prevent stale events.
      setEvents(Array.isArray(detail.events) ? detail.events : []);
    } catch (err) {
      if (requestId === selectionRequestRef.current) {
        console.warn('Could not load deep detail for selected email; showing the ledger record only:', err);
        setEvents([]);
      }
    }
  };

  const handleReanalyzeIncident = async (incident: ComprehensiveIncidentRecord) => {
    const fresh = await reanalyzeIncident(incident.incident_id, tenantId);
    await refreshLedger();
    setSelectedIncident(fresh);
    setActiveInvestigationId(fresh.incident_id);
    setEvents(Array.isArray(fresh.events) ? fresh.events : []);
    setActiveNav('triage');
    setDetailModalOpen(true);
  };

  const handleSelectIncident = async (incident: ComprehensiveIncidentRecord) => {
    setDetailModalOpen(true);
    await selectIncidentContext(incident);
  };

  return (
    <div className="flex min-h-screen bg-[#f7f8fa] text-[#111318]">
      {/* Hidden File Input for Real Email Payload Ingestion */}
      <input
        type="file"
        ref={fileInputRef}
        onChange={handleFileUpload}
        accept=".eml,.msg,message/rfc822"
        className="hidden"
      />

      {/* 1. Left Fixed Sidebar */}
      <aside className="hidden lg:flex w-[236px] bg-white border-r border-[#e7e9ee] p-[22px_14px] fixed inset-y-0 left-0 z-30 flex-col justify-between">
        <div>
          {/* Brand */}
          <div className="flex items-center gap-2.5 px-2.5 pb-6">
            <img
              src="/images/mailvantas-logo.png"
              alt="MailVantas security logo"
              className="w-[38px] h-[38px] rounded-[9px] object-cover shrink-0"
            />
            <strong className="text-[16px] tracking-[-0.04em] font-bold">
              Mail<span className="text-[#9aa0aa] font-normal">Vantas</span>
            </strong>
          </div>

          {/* Workspace Nav Section */}
          <div className="text-[10px] uppercase text-[#a0a5af] font-bold px-[11px] pt-[13px] pb-[7px] tracking-[0.1em]">
            Workspace
          </div>
          <nav className="space-y-0.5">
            <button
              onClick={() => setActiveNav('overview')}
              className={`w-full flex items-center gap-[11px] px-[11px] py-2.5 rounded-lg text-[13px] transition-colors ${
                activeNav === 'overview'
                  ? 'bg-[#f0f4ff] text-[#1d5eea] font-[650]'
                  : 'text-[#737986] hover:bg-[#f5f6f8] hover:text-[#111318]'
              }`}
            >
              <span className="w-[17px] text-center text-sm">⌂</span>
              <span>Home</span>
            </button>

            <button
              onClick={() => setActiveNav('stream')}
              className={`w-full flex items-center gap-[11px] px-[11px] py-2.5 rounded-lg text-[13px] transition-colors ${
                activeNav === 'stream'
                  ? 'bg-[#f0f4ff] text-[#1d5eea] font-[650]'
                  : 'text-[#737986] hover:bg-[#f5f6f8] hover:text-[#111318]'
              }`}
            >
              <span className="w-[17px] text-center text-sm">⚡</span>
              <span>Investigation Timeline</span>
            </button>

            <button
              onClick={() => setActiveNav('triage')}
              className={`w-full flex items-center gap-[11px] px-[11px] py-2.5 rounded-lg text-[13px] transition-colors ${
                activeNav === 'triage'
                  ? 'bg-[#f0f4ff] text-[#1d5eea] font-[650]'
                  : 'text-[#737986] hover:bg-[#f5f6f8] hover:text-[#111318]'
              }`}
            >
              <span className="w-[17px] text-center text-sm">◉</span>
              <span>Protected Inbox</span>
            </button>

            <button
              onClick={() => setActiveNav('senders')}
              className={`w-full flex items-center gap-[11px] px-[11px] py-2.5 rounded-lg text-[13px] transition-colors ${
                activeNav === 'senders'
                  ? 'bg-[#f0f4ff] text-[#1d5eea] font-[650]'
                  : 'text-[#737986] hover:bg-[#f5f6f8] hover:text-[#111318]'
              }`}
            >
              <span className="w-[17px] text-center text-sm">◎</span>
              <span>Sender Intelligence</span>
            </button>
            <button
              onClick={() => setActiveNav('graph')}
              className={`w-full flex items-center gap-[11px] px-[11px] py-2.5 rounded-lg text-[13px] transition-colors ${
                activeNav === 'graph'
                  ? 'bg-[#f0f4ff] text-[#1d5eea] font-[650]'
                  : 'text-[#737986] hover:bg-[#f5f6f8] hover:text-[#111318]'
              }`}
            >
              <span className="w-[17px] text-center text-sm">✦</span>
              <span>Attack Graph</span>
            </button>

            <button
              onClick={() => setActiveNav('surface')}
              className={`w-full flex items-center gap-[11px] px-[11px] py-2.5 rounded-lg text-[13px] transition-colors ${
                activeNav === 'surface'
                  ? 'bg-[#f0f4ff] text-[#1d5eea] font-[650]'
                  : 'text-[#737986] hover:bg-[#f5f6f8] hover:text-[#111318]'
              }`}
            >
              <span className="w-[17px] text-center text-sm">⊞</span>
              <span>Exposure Intelligence</span>
            </button>

            <button
              onClick={() => setActiveNav('governance')}
              className={`w-full flex items-center gap-[11px] px-[11px] py-2.5 rounded-lg text-[13px] transition-colors ${
                activeNav === 'governance'
                  ? 'bg-[#f0f4ff] text-[#1d5eea] font-[650]'
                  : 'text-[#737986] hover:bg-[#f5f6f8] hover:text-[#111318]'
              }`}
            >
              <span className="w-[17px] text-center text-sm">▤</span>
              <span>Governance & Trust</span>
            </button>
          </nav>
        </div>

        {/* Bottom Workspace Badge */}
        <div className="border-t border-[#e7e9ee] pt-3.5 space-y-2">
          <div className="px-2.5">
            <div className="flex items-center justify-between mb-1">
              <label className="text-[10px] uppercase font-bold text-[#a0a5af]">{localAccessMode ? 'Local Workspace' : 'Authenticated Tenant'}</label>
              <span className="text-[9px] font-mono text-[#16945b] bg-[#eef8f2] px-1.5 py-0.5 rounded">{localAccessMode ? 'LOCAL' : 'VERIFIED'}</span>
            </div>
            <div className="w-full text-xs font-mono bg-[#f4f5f8] border border-[#e7e9ee] rounded px-2 py-1.5 text-[#111318] truncate flex items-center justify-between">
              <span>{tenantId}</span>
              <span className="text-[10px] text-[#737986]" title={localAccessMode ? 'Bound to this local single-user workspace' : 'Tenant context is cryptographically bound to authenticated session'}>{localAccessMode ? '⌂' : '🔒'}</span>
            </div>
          </div>
          <div className="flex items-center gap-2.5 px-2.5 py-1.5">
            <div className="w-7 h-7 rounded-full bg-[#e9edf3] grid place-items-center text-[10px] font-bold text-[#111318]">
              {localAccessMode ? 'LA' : 'SE'}
            </div>
            <div className="flex-1 truncate text-left">
              <b className="text-xs text-[#111318] block leading-tight truncate">{localAccessMode ? 'Local analyst' : tenantId}</b>
              <small className="text-[10px] text-[#737986] block leading-tight">{tenantId}</small>
            </div>
            <span className="text-[#16945b] text-[10px] font-bold">● {localAccessMode ? 'LOCAL' : 'L1'}</span>
          </div>
        </div>
      </aside>

      {/* 2. Main Content Area */}
      <main className="ml-0 w-full p-[18px_16px_36px] lg:ml-[236px] lg:w-[calc(100%-236px)] lg:p-[30px_36px_44px] max-w-[1600px]">
        {/* Backend Connectivity Banner */}
        {backendError && (
          <div className="mb-6 p-4 rounded-xl bg-rose-50 border border-rose-200 text-rose-700 flex items-center justify-between text-xs font-mono">
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-rose-600 animate-pulse" />
              <span>BACKEND ERROR: {backendError}</span>
            </div>
            <button
              onClick={refreshLedger}
              className="px-3 py-1 bg-white border border-rose-300 rounded font-bold hover:bg-rose-100 transition"
            >
              RETRY CONNECTION
            </button>
          </div>
        )}

        {/* Header */}
        <header className="flex flex-wrap items-start justify-between gap-4 mb-5 lg:mb-7">
          <div>
            <div className="flex items-center gap-2 text-xs text-[#737986] mb-1.5 font-medium">
              <span>PERSONAL EMAIL PROTECTION</span>
              <span>&middot;</span>
              <span className="font-mono text-[#16945b] font-bold">
                Backend: {systemHealth ? systemHealth.status : (backendError ? 'OFFLINE' : 'CONNECTING...')}
              </span>
              <span>&middot;</span>
              <span className="font-mono text-[#111318]">Mode: {platformMode}</span>
            </div>
            <h1 className="text-[27px] font-bold tracking-[-0.04em] m-0 text-[#111318]">Email Protection</h1>
            <div className="text-[13px] text-[#737986] mt-1.5 font-normal">
              Your personal email security command center. Review investigated messages, understand findings, and decide what needs attention.
            </div>
          </div>
          <div className="flex gap-2">
            {!localAccessMode && (
              <button
                onClick={() => setShowAuthModal(true)}
                className="border border-[#e7e9ee] bg-white px-3.5 py-2.5 rounded-lg text-xs font-medium text-[#535963] shadow-[0_1px_1px_rgba(0,0,0,0.02)] hover:bg-[#f7f8fa] transition cursor-pointer flex items-center gap-1.5"
                title="Configure Authentication Token & Tenant"
              >
                <span>🔑 Session Auth</span>
              </button>
            )}
            <button
              onClick={refreshLedger}
              disabled={loading}
              className="border border-[#e7e9ee] bg-white px-3.5 py-2.5 rounded-lg text-xs font-medium text-[#535963] shadow-[0_1px_1px_rgba(0,0,0,0.02)] hover:bg-[#f7f8fa] transition cursor-pointer flex items-center gap-1.5"
            >
              <span>{loading ? '↻ Syncing...' : '↻ Refresh Ledger'}</span>
            </button>
            <button
              onClick={() => fileInputRef.current?.click()}
              disabled={uploadLoading}
              className="bg-[#111318] text-white border border-[#111318] px-3.5 py-2.5 rounded-lg text-xs font-semibold shadow-sm hover:bg-[#252830] transition cursor-pointer flex items-center gap-1.5"
            >
              <span>{uploadLoading ? 'Ingesting EML...' : '+ Upload & Investigate EML'}</span>
            </button>
          </div>
        </header>

        <nav className="mb-4 flex gap-1.5 overflow-x-auto pb-1 lg:hidden" aria-label="Main navigation">
          {([
            ['overview', 'Home'],
            ['triage', 'Protected Inbox'],
            ['stream', 'Timeline'],
            ['senders', 'Senders'],
            ['graph', 'Attack Graph'],
            ['surface', 'Exposure'],
            ['governance', 'Governance'],
          ] as const).map(([key, label]) => (
            <button key={key} type="button" onClick={() => setActiveNav(key)} className={`shrink-0 rounded-lg px-3 py-2 text-[11px] font-semibold ${activeNav === key ? 'bg-[#111318] text-white' : 'border border-[#e7e9ee] bg-white text-[#535963]'}`}>{label}</button>
          ))}
        </nav>

        {selectedIncident && ['triage', 'stream', 'graph', 'surface'].includes(activeNav) && (
          <SelectedEmailContext
            incident={selectedIncident}
            onClearSelection={() => {
              setSelectedIncident(null);
              setActiveNav('triage');
            }}
            onOpenDetails={() => setDetailModalOpen(true)}
          />
        )}

        {/* View Routing */}
        {activeNav === 'stream' ? (
          <div className="space-y-6">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-bold text-[#111318]">
                  Investigation Timeline & Evidence Trail
                  {activeStreamingIncidentId && (
                    <span className="text-xs font-mono font-normal text-[#737986] ml-2">
                      ({activeStreamingIncidentId})
                    </span>
                  )}
                </h2>
                <p className="text-xs text-[#737986]">See the recorded actions and evidence for the selected email. A missing stage means no event was recorded; it does not mean that check passed or that the email is safe. {activeStreamingIncidentId ? `Investigation: ${activeStreamingIncidentId}` : activeInvestigationId ? `Selected: ${activeInvestigationId}` : 'No investigation selected.'}</p>
              </div>
              <button onClick={() => setActiveNav('overview')} className="text-xs text-[#2563eb] font-semibold hover:underline">
                ← Back to Home
              </button>
            </div>
            <AgentLiveStreamVisualizer
              events={events}
              isStreaming={isStreaming}
              incident={selectedIncident?.incident_id === (activeStreamingIncidentId || activeInvestigationId) ? selectedIncident : null}
              onClear={() => setEvents([])}
            />
          </div>
        ) : activeNav === 'triage' ? (
          <section className="space-y-5">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-bold text-[#111318]">Protected Inbox</h2>
                <p className="text-xs text-[#737986]">Each row is an investigated email. Select a message to review its verdict, evidence, and context changes.</p>
              </div>
              <button onClick={() => setActiveNav('overview')} className="text-xs text-[#2563eb] font-semibold hover:underline">
                ← Back to Home
              </button>
            </div>
            <div className="bg-white border border-[#e7e9ee] rounded-xl shadow-sm overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3 p-4 border-b border-[#e7e9ee]">
                <div className="text-xs text-[#737986]">{filteredIncidents.length} matching investigations</div>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    placeholder="Search sender, subject, vector..."
                    value={searchFilter}
                    onChange={(event) => setSearchFilter(event.target.value)}
                    className="text-xs border border-[#e7e9ee] rounded-lg px-2.5 py-2 text-[#505660] bg-white outline-none w-56"
                  />
                  <select
                    value={severityFilter}
                    onChange={(event) => setSeverityFilter(event.target.value as 'ALL' | SeverityLevel)}
                    className="text-xs border border-[#e7e9ee] rounded-lg px-2.5 py-2 text-[#505660] bg-white outline-none"
                  >
                    <option value="ALL">All priorities</option>
                    <option value="CRITICAL">P1 · Critical</option>
                    <option value="HIGH">P2 · High</option>
                    <option value="MEDIUM">P3 · Medium</option>
                    <option value="LOW">P4 · Low</option>
                  </select>
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left">
                  <thead className="bg-[#fafbfc] border-b border-[#e7e9ee]">
                    <tr>
                      {['Email', 'What MailVantas found', 'Verdict', 'Recommended next step', 'Details'].map((heading) => (
                        <th key={heading} className="p-3 text-[10px] text-[#737986] uppercase tracking-wide font-semibold">{heading}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#e7e9ee]">
                    {filteredIncidents.length === 0 ? (
                      <tr><td colSpan={5} className="p-8 text-center text-xs text-[#737986]">{loading ? 'Loading investigations...' : 'No investigations match these filters.'}</td></tr>
                    ) : filteredIncidents.map((item) => {
                      const verdict = String(item.verdict || 'INCONCLUSIVE').toUpperCase();
                      const nextAction = item.pending_approvals?.length
                        ? 'Review the pending approval request'
                        : item.recommended_actions?.[0]?.action || item.recommended_actions?.[0]?.name || 'Open the analysis and review its evidence';
                      const explanation = item.explanation?.what_does_it_mean
                        || item.explanation?.what_did_we_observe?.[0]
                        || item.evidence_summary?.[0]
                        || 'No plain-language explanation is recorded. Open the investigation details to inspect the available evidence.';
                      return (
                        <tr key={item.incident_id} onClick={() => handleSelectIncident(item)} className="hover:bg-[#f8fafc] cursor-pointer">
                          <td className="p-3 min-w-[220px]">
                            <div className="text-[11px] font-semibold text-[#20232a]">{item.sender || 'Sender not recorded'}</div>
                            <div className="mt-0.5 max-w-[280px] truncate text-[10px] text-[#737986]">{item.subject || item.title || 'Subject not recorded'}</div>
                            <div className="mt-1 font-mono text-[9px] text-slate-400">{item.incident_id} · {item.source_message_id || 'Message ID not retained'}</div>
                          </td>
                          <td className="max-w-[300px] p-3 text-[11px] leading-5 text-[#505660]">{explanation}</td>
                          <td className="p-3"><span className={`inline-flex rounded-full px-2 py-1 text-[10px] font-bold ${verdict === 'MALICIOUS' ? 'bg-rose-50 text-rose-700' : verdict === 'SUSPICIOUS' ? 'bg-amber-50 text-amber-700' : verdict === 'BENIGN' ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-600'}`}>{verdict}</span><div className="mt-1 text-[9px] text-slate-500">{verdict === 'BENIGN' ? 'No threat observed in available checks' : verdict === 'SUSPICIOUS' || verdict === 'MALICIOUS' ? 'Review before interacting' : 'Not enough evidence for a conclusion'}</div></td>
                          <td className="max-w-[220px] p-3 text-[11px] text-[#505660]">{nextAction}</td>
                          <td className="p-3">
                            <details onClick={(event) => event.stopPropagation()} className="text-[10px]">
                              <summary className="cursor-pointer font-semibold text-blue-700">Technical details</summary>
                              <div className="mt-2 space-y-1 text-slate-600">
                                <div>Severity: {item.severity}</div>
                                <div>Risk score: {Number.isFinite(item.overall_risk_score) ? `${item.overall_risk_score}/100` : 'Not recorded'}</div>
                                <div>Confidence: {typeof item.confidence === 'number' ? `${(item.confidence * 100).toFixed(0)}%` : 'Not recorded'}</div>
                                <div>Evidence records: {item.evidence_items?.length ?? 0}</div>
                                <div>Status: {item.status || 'Not recorded'}</div>
                              </div>
                            </details>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        ) : activeNav === 'senders' ? (
          <section className="space-y-5">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-bold text-[#111318]">Sender Intelligence</h2>
                <p className="text-xs text-[#737986]">Review the sender's retained MailVantas investigation history. Previous contact or a familiar address does not prove a message is trustworthy.</p>
              </div>
              <button onClick={() => setActiveNav('overview')} className="text-xs text-[#2563eb] font-semibold hover:underline">← Back to Home</button>
            </div>
            <div className="rounded-xl border border-[#dce6fb] bg-[#f7faff] p-4">
              <div className="text-xs font-semibold text-[#1d5eea]">History scope</div>
              <p className="text-[11px] text-[#505660] mt-1">These patterns include only Gmail messages already investigated and retained by MailVantas. They are not a complete Gmail contact history, and repeat communication does not prove an account is safe.</p>
            </div>
            <div className="bg-white border border-[#e7e9ee] rounded-xl shadow-sm overflow-hidden">
              <div className="p-4 border-b border-[#e7e9ee] flex items-center justify-between">
                <div className="text-xs text-[#737986]">{senderPatterns.length} senders · {senderPatterns.reduce((total, profile) => total + profile.count, 0)} messages represented in sender history</div>
                <button onClick={refreshLedger} disabled={loading} className="text-xs font-semibold text-[#1d5eea] disabled:opacity-50">{loading ? 'Refreshing…' : 'Refresh history'}</button>
              </div>
              {senderPatterns.length === 0 ? (
                <div className="p-10 text-center"><div className="text-sm font-semibold text-[#20232a]">No sender history yet</div><p className="text-xs text-[#737986] mt-1">Connect Gmail and sync messages to build a history from completed investigations.</p></div>
              ) : (
                <div className="overflow-x-auto"><table className="w-full text-left">
                  <thead className="bg-[#fafbfc] text-[10px] uppercase text-[#737986]"><tr><th className="p-3">Sender</th><th className="p-3">Investigated messages</th><th className="p-3">Benign</th><th className="p-3">Suspicious</th><th className="p-3">Inconclusive</th><th className="p-3">Latest subject</th><th className="p-3">Latest recorded activity</th></tr></thead>
                  <tbody className="divide-y divide-[#e7e9ee]">{senderPatterns.map((profile) => (
                    <tr key={profile.key} onClick={() => handleSelectIncident(profile.latest)} className="hover:bg-[#f8fafc] cursor-pointer">
                      <td className="p-3 text-xs font-semibold text-[#20232a]">{profile.sender || 'Sender not recorded'}</td>
                      <td className="p-3 text-xs font-mono">{profile.count}</td>
                      <td className="p-3 text-xs font-mono text-emerald-700">{profile.benign}</td>
                      <td className="p-3 text-xs font-mono text-amber-700">{profile.suspicious}</td>
                      <td className="p-3 text-xs font-mono text-slate-600">{profile.inconclusive}</td>
                      <td className="p-3 text-xs text-[#505660] max-w-[260px] truncate">{profile.latest?.subject || profile.latest?.title || 'Subject not recorded'}</td>
                      <td className="p-3 text-[10px] text-[#737986] whitespace-nowrap">{profile.latest.created_at || profile.latest.timestamp ? new Date(profile.latest.created_at || profile.latest.timestamp).toLocaleString() : 'Not recorded'}</td>
                    </tr>
                  ))}</tbody>
                </table></div>
              )}
            </div>
          </section>
        ) : activeNav === 'graph' ? (
          <div className="space-y-6">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div>
                <h2 className="text-lg font-bold text-[#111318]">Attack Graph</h2>
                <p className="text-xs text-[#737986]">Relationships below are limited to the selected email's recorded entities and evidence. Select another email only when you want to change the investigation context.</p>
              </div>
              <div className="flex items-center gap-2">
                <label htmlFor="attack-graph-incident" className="text-[10px] font-semibold text-[#64748b]">INVESTIGATED EMAIL</label>
                <select
                  id="attack-graph-incident"
                  value={activeInvestigationId || selectedIncident?.incident_id || incidentList[0]?.incident_id || ''}
                  onChange={(event) => {
                    const chosen = incidentList.find((item) => item.incident_id === event.target.value);
                    if (chosen) { void selectIncidentContext(chosen); }
                  }}
                  className="max-w-[420px] rounded-lg border border-[#dce2eb] bg-white px-3 py-2 text-xs text-[#334155]"
                >
                  {incidentList.map((item) => <option key={item.incident_id} value={item.incident_id}>{item.incident_id} · {(item.subject || item.title || 'Untitled email').slice(0, 72)} · {item.sender || 'Unknown sender'}</option>)}
                </select>
              </div>
            </div>
            <AttackGraphVisualizer incident={(selectedIncident?.incident_id === activeInvestigationId ? selectedIncident : incidentList.find((item) => item.incident_id === activeInvestigationId)) || incidentList[0] || null} />
          </div>
        ) : activeNav === 'surface' ? (
          <div className="space-y-6">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-bold text-[#111318]">Exposure Intelligence</h2>
                <p className="text-xs text-[#737986]">Review indicators observed in investigated emails. Use the scope control below to switch between the selected email and the full retained investigation set.</p>
              </div>
              <button onClick={() => setActiveNav('overview')} className="text-xs text-[#2563eb] font-semibold hover:underline">
                ← Back to Home
              </button>
            </div>
            <ExposureView incidents={selectedIncident ? incidentList.map((item) => item.incident_id === selectedIncident.incident_id ? selectedIncident : item) : incidentList} selectedIncidentId={selectedIncident?.incident_id || null} />
          </div>
        ) : activeNav === 'governance' ? (
          <div className="bg-white border border-[#e7e9ee] rounded-xl p-6 shadow-sm space-y-5 font-sans">
            <div className="flex items-center justify-between border-b border-[#e7e9ee] pb-4">
              <div>
                <h3 className="text-sm font-bold text-[#111318]">Governance & Trust</h3>
                <p className="text-xs text-[#737986]">Governance records, approval controls, audit history and actual integration configuration reported by the backend.</p>
              </div>
              <span className="text-xs bg-slate-100 text-slate-700 font-bold px-3 py-1 rounded-full">
                Policy state is available in the policy details
              </span>
            </div>

            <div className="flex flex-wrap gap-2 border-b border-[#e7e9ee] pb-3" role="tablist" aria-label="Governance areas">
              {([
                ['trust', 'Governance & Trust'],
                ['integrations', 'External Integrations'],
                ['audit', 'Audit & Approvals'],
              ] as const).map(([key, label]) => (
                <button key={key} type="button" role="tab" aria-selected={governanceTab === key} onClick={() => setGovernanceTab(key)} className={`rounded-lg px-3 py-2 text-xs font-semibold ${governanceTab === key ? 'bg-[#111318] text-white' : 'bg-[#f4f5f8] text-[#535963] hover:bg-[#eceef2]'}`}>{label}</button>
              ))}
            </div>

            {governanceTab === 'trust' && (
            <>
            {/* Trust Score Card */}
            {trustScore && (
              <div className="p-4 rounded-xl bg-[#f8fafc] border border-[#e7e9ee] space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-bold text-[#737986] uppercase">MailVantas Engine Quality</span>
                  <span className="text-lg font-mono font-bold text-slate-900">
                    {trustScore.overall_score == null ? "Not enough data" : `${trustScore.overall_score}%`}
                  </span>
                </div>
                <p className="text-[10px] text-[#737986]">This is an internal MailVantas agent-quality diagnostic. It does not rate your Gmail account, determine whether an email is safe, or prove organizational compliance.</p>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {trustScore.components?.map((c, idx) => (
                    <div key={idx} className="p-3 bg-white border border-[#e7e9ee] rounded-lg">
                      <div className="text-[11px] font-bold text-[#111318]">{c.name}</div>
                      <div className="text-[10px] text-[#737986] mt-0.5">{c.metric_value}</div>
                      <div className="text-xs font-mono font-bold text-[#1d5eea] mt-1">{c.score == null ? "Not enough data" : `${c.score}%`}</div>
                      <p className="mt-1 text-[10px] leading-4 text-[#737986]">{c.rationale}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}


            </>
            )}

            {governanceTab === 'integrations' && (
            <section className="space-y-3">
              <div className="border-b border-[#e7e9ee] pb-3">
                <h4 className="text-sm font-semibold text-[#111318]">External Integrations</h4>
                <p className="text-[11px] text-[#737986] mt-1">Statuses below are returned by the integration registry. A listed connector does not imply event forwarding is configured or that exports have succeeded.</p>
              </div>
              {governanceLoadError && <p className="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-lg p-3">{governanceLoadError}</p>}
              {integrationStatuses.length === 0 ? (
                <div className="rounded-lg border border-dashed border-[#d9dde5] p-5 text-center">
                  <div className="text-xs font-semibold text-[#374151]">No integration records returned</div>
                  <p className="text-[11px] text-[#737986] mt-1">SIEM forwarding is not verified from the current API response.</p>
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {integrationStatuses.map((integration, index) => (
                    <div key={String(integration.integration_id || integration.name || index)} className="rounded-lg border border-[#e7e9ee] p-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-[#111318]">{String(integration.name || integration.provider || integration.integration_id || 'Integration')}</span>
                        <span className="text-[10px] font-bold rounded-full px-2 py-1 bg-slate-100 text-slate-700">{String(integration.status || (integration.configured ? 'CONFIGURED' : 'NOT CONFIGURED'))}</span>
                      </div>
                      <p className="text-[11px] text-[#737986] mt-2">{String(integration.health_message || integration.detail || 'No additional status detail supplied by the integration registry.')}</p>
                      <div className="mt-2 grid grid-cols-2 gap-2 text-[10px] text-[#64748b]">
                        <div>Configured: {typeof integration.configured === 'boolean' ? (integration.configured ? 'Yes' : 'No') : 'Not reported'}</div>
                        <div>Enabled: {typeof integration.enabled === 'boolean' ? (integration.enabled ? 'Yes' : 'No') : 'Not reported'}</div>
                        <div>Last checked: {String(integration.last_checked || integration.last_health_check || 'Not reported')}</div>
                        <div>Last successful: {String(integration.last_success_at || 'Not reported')}</div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            )}

            {governanceTab === 'audit' && (
            <>
            <section className="space-y-3">
              <div>
                <h4 className="text-sm font-semibold text-[#111318]">Audit & Approvals</h4>
                <p className="text-[11px] text-[#737986] mt-1">Tenant-scoped audit records returned by the backend. This is not a SIEM delivery log.</p>
              </div>
            {/* Pending Approvals Queue */}
            <div className="space-y-3">
              <h4 className="text-xs font-mono font-bold uppercase text-[#737986]">
                Pending Human Approval Tokens across Tenant ({metrics.pendingApprovals})
              </h4>
              <div className="divide-y divide-[#e7e9ee] border border-[#e7e9ee] rounded-xl overflow-hidden bg-white">
                {incidentList.flatMap((inc) => (inc.pending_approvals || []).map((appr) => ({ ...appr, incident: inc }))).length === 0 ? (
                  <div className="p-6 text-center text-xs text-[#a0a5af] font-mono">
                    No pending approval records were returned. This does not by itself establish that every policy or action is satisfied.
                  </div>
                ) : (
                  incidentList.flatMap((inc) => (inc.pending_approvals || []).map((appr) => ({ ...appr, incident: inc }))).map((item, idx) => (
                    <div key={idx} className="p-4 flex items-center justify-between hover:bg-[#f8fafc] transition">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-bold font-mono text-[#111318]">{item.tool_name}</span>
                          <span className="text-[10px] font-mono font-bold text-amber-700 bg-amber-50 px-2 py-0.5 rounded border border-amber-200">
                            Token: {item.approval_token}
                          </span>
                          <span className="text-[10px] font-mono text-[#737986]">
                            Incident: {item.incident.incident_id}
                          </span>
                        </div>
                        <p className="text-xs text-[#737986] mt-1">{item.reasoning}</p>
                      </div>
                      <button
                        onClick={() => {
                          setActiveProposal({
                            approval_token: item.approval_token,
                            tool_name: item.tool_name,
                            risk_level: item.risk_level,
                            parameters: item.parameters,
                            reasoning: item.reasoning,
                            target_identity: item.incident.target_identity || item.incident.recipient,
                            incident_id: item.incident.incident_id,
                          });
                          setApprovalModalOpen(true);
                        }}
                        className="px-3 py-1.5 bg-[#111318] hover:bg-[#252830] text-white rounded-lg text-xs font-mono uppercase font-bold transition"
                      >
                        Authorize Token
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>

              {auditEntries.length === 0 ? (
                <div className="rounded-lg border border-dashed border-[#d9dde5] p-5 text-center text-xs text-[#737986]">No audit records returned for this tenant.</div>
              ) : (
                <div className="overflow-x-auto rounded-lg border border-[#e7e9ee]">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-[#fafbfc] text-[10px] uppercase text-[#737986]"><tr><th className="p-3">Time</th><th className="p-3">Action</th><th className="p-3">Actor</th><th className="p-3">Record</th></tr></thead>
                    <tbody className="divide-y divide-[#e7e9ee]">{auditEntries.slice(0, 50).map((entry, index) => (
                      <tr key={String(entry.audit_id || entry.id || index)}>
                        <td className="p-3 whitespace-nowrap">{String(entry.timestamp || entry.created_at || 'Time unavailable')}</td>
                        <td className="p-3">{String(entry.action || entry.event_type || 'Action unavailable')}</td>
                        <td className="p-3">{String(entry.actor || entry.actor_id || 'Actor unavailable')}</td>
                        <td className="p-3 font-mono">{String(entry.resource_id || entry.incident_id || entry.id || '—')}</td>
                      </tr>
                    ))}</tbody>
                  </table>
                </div>
              )}
            </section>
            </>
            )}
          </div>
        ) : (
          <>
            {isStreaming && (
              <button
                type="button"
                onClick={() => setActiveNav('stream')}
                className="block w-full text-left mb-3.5"
                title="Open the live investigation"
              >
                <PixelAgents mood={moodFromEvent(events[events.length - 1]?.event_type, isStreaming)} compact />
              </button>
            )}
            {/* Personal Gmail Protection */}
            <section className="bg-white border border-[#e7e9ee] rounded-xl p-4 mb-3.5 shadow-sm">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-[220px]">
                  <div className="flex items-center gap-2">
                    <span className="text-lg">✉</span>
                    <h2 className="text-sm font-bold text-[#111318]">Personal Gmail Protection</h2>
                    <span className={`text-[10px] font-bold px-2 py-1 rounded-full ${gmailStatus?.status === 'CONNECTED' ? 'bg-[#eaf8f1] text-[#16945b]' : 'bg-[#fff7e7] text-[#9a6700]'}`}>
                      {gmailStatus?.status === 'CONNECTED' ? 'CONNECTED' : 'NOT CONNECTED'}
                    </span>
                  </div>
                  <p className="text-xs text-[#737986] mt-1">
                    {gmailStatus?.status === 'CONNECTED' ? `${gmailStatus.email_address || 'Gmail mailbox'} · ${gmailStatus.processed_message_count ?? 0} message IDs processed · ${gmailStatus.monitoring ? 'live monitoring active' : 'initial sync pending'}` : 'Connect your Gmail account to analyse incoming inbox messages.'}
                  </p>
                  <p className="text-[10px] text-[#737986] mt-1">Last successful sync: {gmailStatus?.last_sync_at ? new Date(gmailStatus.last_sync_at).toLocaleString() : 'Not recorded'}</p>
                  {gmailStatus?.revocation_pending && <p className="text-[10px] text-amber-700 mt-1">Google token revocation is pending retry; the mailbox is locally disconnected.</p>}
                  {gmailMessage && <p className="text-xs text-[#2563eb] mt-2" role="status">{gmailMessage}</p>}
                </div>
                <div className="flex flex-wrap gap-2">
                  <button onClick={refreshGmailStatus} disabled={gmailBusy} className="border border-[#e7e9ee] rounded-lg px-3 py-2 text-xs font-semibold hover:bg-[#f7f8fa]">Refresh status</button>
                  {gmailStatus?.status === 'CONNECTED' ? (
                    <button onClick={handleSyncGmail} disabled={gmailBusy} className="bg-[#111318] text-white rounded-lg px-3 py-2 text-xs font-semibold disabled:opacity-50">{gmailBusy ? 'Working…' : 'Sync Gmail now'}</button>
                  ) : (
                    <button onClick={handleConnectGmail} disabled={gmailBusy} className="bg-[#1d5eea] text-white rounded-lg px-3 py-2 text-xs font-semibold disabled:opacity-50">{gmailBusy ? 'Connecting…' : 'Connect Gmail'}</button>
                  )}
                </div>
              </div>
              <p className="text-[10px] text-[#737986] mt-3">Read-only Gmail access. MailVantas analyses messages and displays warnings; it does not silently delete or move email.</p>
            </section>

            <section className="mb-3.5 rounded-xl border border-[#e7e9ee] bg-white p-4 shadow-sm">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-[10px] font-bold uppercase tracking-wider text-[#737986]">Overall protection status</div>
                  <div className="mt-1 text-sm font-bold text-[#111318]">
                    {!gmailStatus || gmailStatus.status !== 'CONNECTED'
                      ? 'Gmail protection is not connected'
                      : incidentList.length === 0
                        ? 'Protection status not established — no investigations are recorded'
                        : metrics.incompleteInvestigations > 0 || metrics.verdictCounts.SUSPICIOUS > 0 || metrics.verdictCounts.MALICIOUS > 0
                          ? 'Review required — one or more investigations need attention'
                          : 'No unresolved findings recorded in the retained investigations'}
                  </div>
                  <p className="mt-1 text-[10px] text-[#737986]">This summary reflects the currently retained investigation records. It is not a guarantee that every inbox message has been checked or is safe.</p>
                </div>
                <div className="rounded-lg bg-[#f4f5f8] px-3 py-2 text-[10px] text-[#535963]">
                  Gmail connection: <strong>{gmailStatus?.status || 'Status unavailable'}</strong><br />
                  Last successful sync: <strong>{gmailStatus?.last_sync_at ? new Date(gmailStatus.last_sync_at).toLocaleString() : 'Not recorded'}</strong>
                </div>
              </div>
            </section>

            {/* Top Metrics Row */}
            <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mb-3.5">
              <div className="bg-white border border-[#e7e9ee] rounded-xl p-[18px_19px] shadow-sm">
                <div className="flex justify-between text-[#737986] text-xs font-medium">
                  <span>Emails investigated</span>
                  <span>Database State</span>
                </div>
                <div className="text-[27px] font-bold tracking-[-0.045em] my-3 text-[#111318]">{metrics.totalAnalyzed}</div>
                <div className="text-[11px] text-[#16945b] font-medium">Messages investigated and retained by MailVantas</div>
              </div>

              <div className="bg-white border border-[#e7e9ee] rounded-xl p-[18px_19px] shadow-sm">
                <div className="flex justify-between text-[#737986] text-xs font-medium">
                  <span>High / critical findings</span>
                  <span>Recorded severity</span>
                </div>
                <div className="text-[27px] font-bold tracking-[-0.045em] my-3 text-[#111318]">{metrics.threatsCount}</div>
                <div className="text-[11px] text-[#d04444] font-medium">Recorded HIGH / CRITICAL findings</div>
                <div className="mt-1 text-[9px] text-[#737986]">A zero count does not prove the inbox is safe.</div>
              </div>

              <div className="bg-white border border-[#e7e9ee] rounded-xl p-[18px_19px] shadow-sm">
                <div className="flex justify-between text-[#737986] text-xs font-medium">
                  <span>Actions needing review</span>
                  <span>Policy Gate (L1)</span>
                </div>
                <div className="text-[27px] font-bold tracking-[-0.045em] my-3 text-[#111318]">{metrics.pendingApprovals}</div>
                <div className="text-[11px] text-[#b7791f] font-medium">Awaiting your review or authorization</div>
              </div>

              <div className="bg-white border border-[#e7e9ee] rounded-xl p-[18px_19px] shadow-sm">
                <div className="flex justify-between text-[#737986] text-xs font-medium">
                  <span>Incomplete investigations</span>
                  <span>Needs more evidence</span>
                </div>
                <div className="text-[27px] font-bold tracking-[-0.045em] my-3 text-[#b7791f]">{metrics.incompleteInvestigations}</div>
                <div className="text-[11px] text-[#737986] font-medium">No final safety conclusion has been established</div>
              </div>

            </section>

            <section className="bg-white border border-[#e7e9ee] rounded-xl p-4 shadow-sm space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-[#111318]">Recorded verdict distribution</h3>
                  <p className="text-[11px] text-[#737986]">Counts are calculated from persisted incident verdicts in the currently loaded ledger. Missing verdict fields are shown as inconclusive / not recorded, not inferred from severity.</p>
                </div>
                <span className="text-[10px] text-[#737986]">Sources: {metrics.gmailCount} Gmail · {metrics.manualCount} other / unknown</span>
              </div>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
                {([
                  ['BENIGN', 'Benign', metrics.verdictCounts.BENIGN, 'text-emerald-700 bg-emerald-50'],
                  ['SUSPICIOUS', 'Suspicious', metrics.verdictCounts.SUSPICIOUS, 'text-amber-700 bg-amber-50'],
                  ['MALICIOUS', 'Malicious', metrics.verdictCounts.MALICIOUS, 'text-rose-700 bg-rose-50'],
                  ['INCONCLUSIVE', 'Inconclusive / Unrecorded', metrics.verdictCounts.INCONCLUSIVE, 'text-slate-700 bg-slate-100'],
                ] as const).map(([key, label, count, tone]) => {
                  const isActive = selectedVerdict === key;
                  return (
                    <button
                      key={key}
                      type="button"
                      aria-pressed={isActive}
                      aria-controls="verdict-email-list"
                      onClick={() => setSelectedVerdict((current) => current === key ? null : key)}
                      className={`rounded-lg p-3 text-left border transition focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 ${tone} ${isActive ? 'border-[#1d5eea] ring-2 ring-[#1d5eea]/25 shadow-sm' : 'border-transparent hover:border-[#cbd5e1] hover:shadow-sm'}`}
                    >
                      <div className="text-[10px] font-semibold">{label}</div>
                      <div className="text-xl font-bold mt-1">{count}</div>
                      <div className="mt-1 text-[9px] font-medium opacity-75">{isActive ? 'Selected · click to close' : 'Click to view emails'}</div>
                    </button>
                  );
                })}
              </div>

              {selectedVerdict && (
                <div id="verdict-email-list" className="rounded-lg border border-[#dfe3ea] bg-[#fbfcfe] overflow-hidden">
                  <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 border-b border-[#e7e9ee] bg-white">
                    <div>
                      <h4 className="text-xs font-semibold text-[#111318]">
                        {selectedVerdict === 'INCONCLUSIVE' ? 'Inconclusive / Unrecorded' : selectedVerdict.charAt(0) + selectedVerdict.slice(1).toLowerCase()} emails
                        <span className="ml-2 text-[#737986]">({verdictBuckets[selectedVerdict].length})</span>
                      </h4>
                      <p className="text-[10px] text-[#737986]">Sender, subject, and the existing incident timeline</p>
                    </div>
                    <button
                      type="button"
                      onClick={() => setSelectedVerdict(null)}
                      className="rounded-md border border-[#d8dce4] bg-white px-2.5 py-1 text-[10px] font-semibold text-[#535963] hover:bg-[#f3f5f8] focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                    >
                      Close
                    </button>
                  </div>
                  <div className="max-h-80 overflow-y-auto overscroll-contain divide-y divide-[#edf0f4]" role="list" aria-label={`${selectedVerdict.toLowerCase()} email list`}>
                    {verdictBuckets[selectedVerdict].length === 0 ? (
                      <p className="px-3 py-6 text-center text-xs text-[#737986]">
                        {selectedVerdict === 'INCONCLUSIVE'
                          ? 'No inconclusive or unrecorded emails found'
                          : `No ${selectedVerdict.toLowerCase()} emails found`}
                      </p>
                    ) : verdictBuckets[selectedVerdict].map((incident) => (
                      <div key={incident.incident_id} role="listitem" className="flex flex-wrap items-center justify-between gap-3 px-3 py-2.5 hover:bg-white">
                        <div
                          className="min-w-0 flex-1 cursor-pointer"
                          role="button"
                          tabIndex={0}
                          onClick={() => void handleSelectIncident(incident)}
                          onKeyDown={(event) => {
                            if (event.key === 'Enter' || event.key === ' ') {
                              event.preventDefault();
                              void handleSelectIncident(incident);
                            }
                          }}
                        >
                          <div className="truncate text-[11px] font-semibold text-[#20242c]" title={incident.sender || 'Unknown sender'}>
                            {incident.sender || 'Unknown sender'}
                          </div>
                          <div className="truncate text-[11px] text-[#626a76]" title={incident.subject || incident.title || 'No subject'}>
                            {incident.subject || incident.title || 'No subject'}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            setActiveNav('stream');
                            void selectIncidentContext(incident);
                          }}
                          className="shrink-0 text-[10px] font-semibold text-[#1d5eea] hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
                        >
                          Timeline
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </section>

            <details className="mb-3.5 rounded-xl border border-[#e7e9ee] bg-white p-4 shadow-sm">
              <summary className="cursor-pointer text-xs font-semibold text-[#535963]">Technical analysis metrics</summary>
              <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="rounded-lg bg-[#f8fafc] p-3"><div className="text-[10px] uppercase text-[#737986]">Average confidence</div><div className="mt-1 text-lg font-bold text-[#111318]">{metrics.confidenceRate}</div><p className="mt-1 text-[10px] text-[#737986]">Based on {metrics.confidenceSampleCount} recorded values. This is an internal analysis metric, not a safety probability.</p></div>
                <div className="rounded-lg bg-[#f8fafc] p-3"><div className="text-[10px] uppercase text-[#737986]">Platform mode</div><div className="mt-1 text-lg font-bold text-[#111318]">{platformMode}</div></div>
                <div className="rounded-lg bg-[#f8fafc] p-3"><div className="text-[10px] uppercase text-[#737986]">Backend state</div><div className="mt-1 text-lg font-bold text-[#111318]">{systemHealth?.status || 'Not available'}</div></div>
              </div>
            </details>

            {/* Bottom Grid: Recent Email Investigations & Threat Vectors */}
            <section className="grid grid-cols-1 lg:grid-cols-[minmax(0,1.75fr)_minmax(300px,0.75fr)] gap-3.5">
              {/* Recent Investigations Table */}
              <div className="bg-white border border-[#e7e9ee] rounded-xl shadow-sm overflow-hidden">
                <div className="flex justify-between items-center p-[17px_19px] border-b border-[#e7e9ee]">
                  <div>
                    <div className="text-[13px] font-bold text-[#111318]">Recent Email Investigations</div>
                    <div className="text-[11px] text-[#737986]">
                      Click any incident to inspect attack graph, evidence & containment
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      placeholder="Filter sender, vector..."
                      value={searchFilter}
                      onChange={(e) => setSearchFilter(e.target.value)}
                      className="text-xs border border-[#e7e9ee] rounded-lg px-2.5 py-1 text-[#505660] bg-white outline-none w-40"
                    />
                    <select
                      value={severityFilter}
                      onChange={(e) => setSeverityFilter(e.target.value as 'ALL' | SeverityLevel)}
                      className="text-xs border border-[#e7e9ee] rounded-lg px-2.5 py-1 text-[#505660] bg-white outline-none"
                    >
                      <option value="ALL">All Severities</option>
                      <option value="CRITICAL">Critical</option>
                      <option value="HIGH">High</option>
                      <option value="MEDIUM">Medium</option>
                      <option value="LOW">Low</option>
                    </select>
                  </div>
                </div>

                <div className="overflow-x-auto max-h-[500px]">
                  <table className="w-full border-collapse">
                    <thead className="sticky top-0 bg-[#fafbfc] border-b border-[#e7e9ee] z-10">
                      <tr>
                        <th className="text-left text-[10px] text-[#969ba5] uppercase tracking-[0.06em] font-[650] p-[13px_17px]">
                          Sender / Subject
                        </th>
                        <th className="text-left text-[10px] text-[#969ba5] uppercase tracking-[0.06em] font-[650] p-[13px_17px]">
                          Observed signal
                        </th>
                        <th className="text-left text-[10px] text-[#969ba5] uppercase tracking-[0.06em] font-[650] p-[13px_17px]">
                          Priority
                        </th>
                        <th className="text-left text-[10px] text-[#969ba5] uppercase tracking-[0.06em] font-[650] p-[13px_17px]">
                          Next step
                        </th>
                        <th className="text-left text-[10px] text-[#969ba5] uppercase tracking-[0.06em] font-[650] p-[13px_17px]">
                          Actions
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#e7e9ee]">
                      {filteredIncidents.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="p-8 text-center text-xs text-[#737986] font-mono">
                            {loading ? 'Fetching incidents from backend...' : 'No incidents match the selected filter.'}
                          </td>
                        </tr>
                      ) : (
                        filteredIncidents.map((item) => (
                          <tr
                            key={item.incident_id}
                            onClick={() => handleSelectIncident(item)}
                            className="hover:bg-[#f8fafc] transition-colors cursor-pointer"
                          >
                            <td className="p-[13px_17px]">
                              <span className="font-[650] text-[#20232a] text-[11px] block">{item.sender}</span>
                              <small className="block text-[#989da7] font-normal text-[10px] mt-0.5 truncate max-w-xs">
                                {item.subject || item.title}
                              </small>
                            </td>
                            <td className="p-[13px_17px] text-[11px] font-medium text-[#505660]">
                              {item.threat_category || 'No category recorded'}
                            </td>
                            <td className="p-[13px_17px]">
                              <span
                                className={`inline-flex items-center px-2 py-0.5 rounded-full text-[9px] font-bold ${
                                  item.severity === 'CRITICAL'
                                    ? 'bg-rose-50 text-rose-600'
                                    : item.severity === 'HIGH'
                                    ? 'bg-orange-50 text-orange-600'
                                    : 'bg-blue-50 text-blue-600'
                                }`}
                              >
                                {item.severity}
                              </span>
                            </td>
                            <td className="p-[13px_17px] text-[11px] text-[#505660]">
                              {item.pending_approvals?.length ? 'Review approval request' : item.recommended_actions?.[0]?.action || item.recommended_actions?.[0]?.name || 'Review recorded evidence'}
                            </td>
                            <td className="p-[13px_17px]">
                              <div className="flex items-center gap-2">
                              {item.pending_approvals && item.pending_approvals.length > 0 ? (
                                <button
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    const appr = item.pending_approvals[0];
                                    setActiveProposal({
                                      ...appr,
                                      target_identity: item.target_identity || item.recipient,
                                      incident_id: item.incident_id,
                                    });
                                    setApprovalModalOpen(true);
                                  }}
                                  className="px-2 py-1 bg-amber-500 hover:bg-amber-600 text-white text-[10px] font-mono uppercase font-bold rounded shadow-sm transition"
                                >
                                  Authorize
                                </button>
                              ) : (
                                <button
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setActiveNav('stream');
                                    void selectIncidentContext(item);
                                  }}
                                  className="text-[10px] font-semibold text-[#1d5eea] hover:underline"
                                >
                                  Timeline
                                </button>
                              )}
                              <button
                                onClick={(e) => handleDeleteIncident(e, item.incident_id)}
                                disabled={deletingIncidentId === item.incident_id}
                                className="px-2 py-1 text-[10px] font-mono font-bold rounded border border-rose-200 text-rose-600 hover:bg-rose-50 disabled:opacity-50 disabled:cursor-not-allowed transition"
                                title="Permanently delete this incident"
                              >
                                {deletingIncidentId === item.incident_id ? 'Deleting...' : 'Delete'}
                              </button>
                              </div>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Threat Vectors Card */}
              <div className="bg-white border border-[#e7e9ee] rounded-xl shadow-sm pb-2">
                <div className="flex justify-between items-center p-[17px_19px] border-b border-[#e7e9ee]">
                  <div className="text-[13px] font-bold text-[#111318]">Observed Investigation Signals</div>
                  <div className="text-[11px] text-[#737986] font-medium">Aggregated across loaded investigations</div>
                </div>
                <div className="divide-y divide-[#e7e9ee]">
                  {threatCategories.map((item, idx) => (
                    <div key={idx} className="flex items-center gap-3 p-[12px_18px]">
                      <div className="text-[15px] font-bold text-[#111318] w-6 font-mono">{item.count}</div>
                      <div className="flex-1 truncate">
                        <b className="text-[11px] text-[#111318] block truncate">{item.name}</b>
                        <span className="text-[10px] text-[#737986]">Observed category · not a threat count</span>
                      </div>
                      <div className="h-1 w-[60px] rounded-full bg-[#e9ebef] overflow-hidden">
                        <div className="h-full bg-[#2563eb]" style={{ width: `${item.progress}%` }}></div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          </>
        )}
      </main>

      {/* 3. Interactive Incident Detail Modal */}
      {selectedIncident && detailModalOpen && (
        <IncidentDetailModal
          incident={selectedIncident}
          onClose={() => setDetailModalOpen(false)}
          onReanalyze={() => handleReanalyzeIncident(selectedIncident)}
          onTriggerContainment={(proposal) => {
            setActiveProposal({
              ...proposal,
              target_identity: selectedIncident.target_identity || selectedIncident.recipient,
              incident_id: selectedIncident.incident_id,
            });
            setDetailModalOpen(false);
            setApprovalModalOpen(true);
          }}
        />
      )}

      {/* 4. Slide-to-Authorize Human Approval Modal */}
      {activeProposal && (
        <HumanApprovalModal
          isOpen={approvalModalOpen}
          onClose={() => setApprovalModalOpen(false)}
          proposal={activeProposal}
          tenantId={tenantId}
          onSuccess={() => {
            refreshLedger();
          }}
        />
      )}

      {/* 5. Production Session Authentication Configuration Modal */}
      {showAuthModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-sm p-4">
          <div className="bg-white rounded-2xl shadow-2xl max-w-lg w-full p-6 border border-[#e7e9ee] space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-[#e7e9ee]">
              <div className="flex items-center gap-2">
                <span className="text-lg">🔑</span>
                <h3 className="font-bold text-[#111318] text-base">SOC Analyst Authentication</h3>
              </div>
              <button
                onClick={() => setShowAuthModal(false)}
                className="text-[#737986] hover:text-[#111318] text-lg font-bold"
              >
                ✕
              </button>
            </div>

            <p className="text-xs text-[#737986] leading-relaxed">
              Paste a JWT issued by your identity provider. The tenant is taken from the token&apos;s tenant_id claim.
            </p>

            <div className="space-y-3">
              <div>
                <label className="block text-[11px] font-bold text-[#535963] uppercase tracking-wider mb-1">
                  Tenant (from token)
                </label>
                <div className="w-full text-xs font-mono p-2.5 bg-[#f8fafc] border border-[#e7e9ee] rounded-lg">
                  {getTokenTenant(tokenInput) || 'No valid token'}
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-bold text-[#535963] uppercase tracking-wider mb-1">
                  Bearer JWT
                </label>
                <textarea
                  rows={4}
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value.trim())}
                  placeholder="Paste eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
                  className="w-full text-xs font-mono p-2.5 bg-[#f8fafc] border border-[#e7e9ee] rounded-lg outline-none focus:border-blue-500 resize-none break-all"
                />
              </div>
            </div>

            <div className="flex items-center justify-between pt-3 border-t border-[#e7e9ee]">
              <button
                onClick={() => {
                  setTokenInput('');
                  if (typeof window !== 'undefined') {
                    localStorage.removeItem('mailvantas_auth_token');
                    sessionStorage.removeItem('mailvantas_auth_token');
                  }
                }}
                className="text-xs text-rose-600 font-medium hover:underline"
              >
                Clear Token
              </button>

              <div className="flex gap-2">
                <button
                  onClick={() => setShowAuthModal(false)}
                  className="px-3.5 py-2 text-xs font-medium text-[#535963] hover:bg-[#f7f8fa] rounded-lg transition"
                >
                  Cancel
                </button>
                <button
                  onClick={() => {
                    if (tokenInput) {
                      setAuthToken(tokenInput);
                      setTenantId(getTokenTenant(tokenInput) || '');
                    }
                    setShowAuthModal(false);
                    refreshLedger();
                  }}
                  className="px-4 py-2 bg-[#111318] hover:bg-[#252830] text-white rounded-lg text-xs font-bold transition shadow-sm"
                >
                  Apply & Sync
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
