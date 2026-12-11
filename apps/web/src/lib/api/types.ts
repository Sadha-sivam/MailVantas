/**
 * Strongly typed schema definitions mirroring backend MailVantas models
 * Source of truth: apps/server.py and apps/agents/
 */

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type IncidentStatus = 'CREATED' | 'INVESTIGATING' | 'PAUSED' | 'CANCELLED' | 'CONTAINMENT_PROPOSED' | 'CONTAINMENT_APPROVED' | 'CONTAINMENT_REJECTED' | 'CLOSED';

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
}

export interface AttackChainStep {
  step?: number;
  stage?: string;
  technique?: string;
  description?: string;
  node?: string;
  type?: string;
}

export interface RecommendedAction {
  name?: string;
  action?: string;
  risk?: string;
  reasoning?: string;
  automated?: boolean;
  requires_approval?: boolean;
}

export interface PendingApproval {
  tool_name: string;
  parameters: Record<string, unknown>;
  reasoning: string;
  approval_token: string;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
}

export interface GraphNode {
  id: string;
  label?: string;
  name?: string;
  type?: string;
  properties?: Record<string, unknown>;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation: string;
  properties?: Record<string, unknown>;
}

export interface GraphContext {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface UnicodeDetails {
  location: string;
  anomaly_type: string;
  detected_chars: string[];
  codepoints: string[];
  raw_text: string;
  cleaned_text: string;
  description: string;
  risk_impact: number;
}

export interface EvidenceItem {
  evidence_id: string;
  type: string;
  value: string;
  source: string;
  timestamp: string;
  confidence: string;
  status: string;
  metadata?: Record<string, unknown> & {
    unicode_details?: UnicodeDetails;
  };
}

export interface Hypothesis {
  hypothesis_id: string;
  statement: string;
  status: string;
  category: string;
  evidence_ids: string[];
  updated_at?: string;
}

export interface DecisionRecord {
  decision_id: string;
  observed: string;
  evidence_ids: string[];
  decision: string;
  action: string;
  reason: string;
  result: string;
  impact?: string;
  confidence: string;
  timestamp: string;
  trigger_evidence_ids?: string[];
  hypothesis_tested?: string;
  alternatives_considered?: string[];
  tool_selected_rationale?: string;
  inputs_rationale?: string;
  result_observed?: string;
  belief_state_impact?: string;
  next_planned_action?: string;
  planner_type?: string;
  model?: string | null;
  reasoning_steps?: string[];
  reasoning_trace?: string | null;
  llm_proposal?: Record<string, unknown> | null;
  override_reason?: string | null;
}

export interface ToolExecutionRecord {
  execution_id: string;
  tool_name: string;
  status: 'COMPLETED' | 'FAILED' | 'RUNNING' | 'SKIPPED';
  input_parameters: Record<string, unknown>;
  started_at: string;
  completed_at?: string | null;
  duration_ms: number;
  result_summary: string;
  raw_response?: string;
  normalized_response?: Record<string, unknown>;
  evidence_created?: string[];
  source?: string;
  confidence?: string;
  error?: string | null;
}

export interface RiskAdjustment {
  component: string;
  delta: number;
  reason: string;
  evidence_id?: string;
  resulting_score: number;
}

export interface RiskProvenance {
  baseline_score: number;
  final_score: number;
  adjustments: RiskAdjustment[];
}

export interface TrustScoreComponent {
  name: string;
  weight: number;
  score: number | null;
  weighted_score: number | null;
  metric_value: string;
  rationale: string;
}

export interface TrustScore {
  overall_score: number | null;
  grade: string | null;
  components: TrustScoreComponent[];
  unsupported_claim_count?: number;
  total_claims_evaluated?: number;
  total_tools_executed?: number;
  failed_tools_count?: number;
}

export interface AgentDecisionState {
  current_objective: string;
  evidence_considered_count: number;
  tools_available_count: number;
  tools_executed_count: number;
  tools_remaining_count: number;
  current_hypothesis: string;
  next_action: string;
  reason: string;
  expected_information_gain: string;
  risk_level: string;
  timeout_remaining: string;
}

export interface VerdictExplanation {
  what_did_we_observe: string[];
  what_does_it_mean: string;
  what_evidence_supports_it: string[];
  what_did_we_investigate: string[];
  what_did_we_not_investigate: string[];
  what_remains_unknown: string[];
  why_did_the_risk_score_change: string[];
  what_should_the_analyst_do_next: string[];
}

export interface ComprehensiveIncidentRecord {
  incident_id: string;
  tenant_id: string;
  title: string;
  severity: SeverityLevel;
  verdict?: 'BENIGN' | 'SUSPICIOUS' | 'MALICIOUS' | 'INCONCLUSIVE' | string | null;
  verdict_detail?: {
    coverage?: { overall_percent?: number; areas?: Record<string, { status?: string; percent?: number; reason?: string }> };
    inconclusive_reasons?: Array<{ code: string; message: string }>;
    recommended_action?: string;
    recommended_action_reason?: string;
    user_summary?: string;
    skipped_checks?: string[];
  } | null;
  overall_risk_score: number;
  confidence: number;
  status: IncidentStatus;
  sender: string;
  recipient: string;
  subject: string;
  sender_display_name?: string | null;
  reply_to?: string | null;
  in_reply_to?: string | null;
  references?: string | null;
  request_signals?: Array<Record<string, unknown>>;
  target_identity: string;
  mail_platform: string;
  source_provider?: string | null;
  source_mailbox_id?: string | null;
  source_message_id?: string | null;
  source_thread_id?: string | null;
  ingestion_source?: string;
  exposure_status: string;
  interaction_required: string;
  cve?: string;
  threat_category: string;
  timestamp: string;
  /** Original RFC 5322 Date header, when parseable; distinct from MailVantas processing time. */
  email_date?: string | null;
  received_at?: string | null;
  attack_chain: AttackChainStep[];
  mitre_techniques: MitreTechnique[];
  evidence_summary: string[];
  recommended_actions: RecommendedAction[];
  pending_approvals: PendingApproval[];
  graph_context: GraphContext;
  evidence_items: EvidenceItem[];
  hypotheses: Hypothesis[];
  decision_trace: DecisionRecord[];
  tool_executions: ToolExecutionRecord[];
  forensic_audit?: Record<string, unknown>;
  claim_evidence_items?: unknown[];
  evidence_graph?: Record<string, unknown>;
  risk_provenance?: RiskProvenance;
  explanation?: VerdictExplanation;
  telemetry?: Record<string, unknown>;
  trust_score?: TrustScore;
  agent_decision_state?: AgentDecisionState;
  state_history?: unknown[];
  events?: AgentLifecycleEvent[];
  created_at: string;
  updated_at: string;
}

export interface AgentLifecycleEvent {
  event_id: string;
  investigation_id: string;
  agent_run_id: string;
  timestamp: string;
  sequence_number: number;
  event_type: string;
  status: string;
  actor: string;
  tool?: string | null;
  evidence_ids: string[];
  decision_id?: string | null;
  message: string;
  duration?: number | null;
  error?: string | null;
  data: Record<string, unknown>;
}

export interface SystemHealthResponse {
  status: 'HEALTHY' | 'DEGRADED';
  timestamp: string;
  environment: string;
  mode: string;
  is_production: boolean;
  database: string;
  integrations: Record<string, string>;
}

export interface ApprovalResponse {
  status: 'DISPATCHED' | 'REJECTED' | 'RECORDED';
  message: string;
  output?: unknown;
}
