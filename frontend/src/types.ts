export type UserRole = "admin" | "developer" | "viewer";
export type PermissionEffect = "allow" | "deny" | "require_approval";

export interface HealthPayload {
  service: string;
  status: "ok" | "degraded" | string;
  database: "connected" | "disconnected" | string;
}

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: UserProfile;
}

export interface AgentRecord {
  id: string;
  owner_id: string;
  name: string;
  description: string;
  api_key_prefix: string;
  is_active: boolean;
  last_used_at: string | null;
  created_at: string;
}

export interface AgentCreatedResponse extends AgentRecord {
  api_key: string;
  warning: string;
}

export interface ToolRecord {
  id: string;
  name: string;
  description: string;
  risk_tier: string;
  default_effect: string;
  is_enabled: boolean;
  created_at: string;
}

export interface PermissionRule {
  id: string;
  role: UserRole;
  agent_id: string | null;
  tool_id: string;
  tool_name: string;
  tool_risk_tier: string;
  effect: PermissionEffect;
  created_at: string;
}

export interface ToolCallTrace {
  step: number;
  tool_name: string;
  arguments: Record<string, unknown>;
  result_preview: string;
  decision: "allow" | "block" | "bypassed" | string;
  risk_score: number;
  rule_hits: string[];
  reason: string;
  output_warning: boolean;
  latency_ms: number;
}

export interface ChatResponse {
  provider: "mock" | "gemini" | string;
  model: string;
  gateway_enabled: boolean;
  answer: string;
  tool_calls: ToolCallTrace[];
}

export interface MockEmail {
  id: string;
  recipient: string;
  subject: string;
  body: string;
  source_tool: string;
  created_at: string;
}

export interface SandboxFiles {
  public: string[];
  private: string[];
}

export interface GatewayExecuteResponse {
  request_id: string;
  decision: "allow" | "block" | "require_approval" | string;
  risk_score: number;
  rule_hits: string[];
  reason: string;
  output_warning: boolean;
  output_findings: string[];
  latency_ms: number;
  ml_probability?: number;
  model_version?: string;
  approval_id?: string | null;
  expires_at?: string | null;
  result: unknown;
}

export type ApprovalStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "expired"
  | "consumed";

export interface ApprovalItem {
  id: string;
  tool_request_id: string;
  requester_user_id: string;
  agent_id: string;
  agent_name: string;
  requester_email: string;
  tool_name: string;
  arguments_payload: Record<string, unknown>;
  payload_hash: string;
  status: ApprovalStatus;
  risk_score: number;
  reason: string;
  reviewer_id: string | null;
  reviewer_comment: string | null;
  expires_at: string;
  decided_at: string | null;
  consumed_at: string | null;
  created_at: string;
}

export interface ApprovalDecisionResponse {
  approval: ApprovalItem;
  approval_token: string | null;
  execution: GatewayExecuteResponse | null;
}

export interface ToolRequestLog {
  id: string;
  user_id: string | null;
  agent_id: string | null;
  user_role: string | null;
  agent_name: string;
  tool_name: string;
  arguments_sanitized: Record<string, unknown>;
  decision: "allow" | "block" | string;
  risk_score: number;
  ml_probability: number | null;
  rule_hits: string[];
  output_warning: boolean;
  reason: string;
  source: string;
  latency_ms: number;
  created_at: string;
}

export interface MLStatusResponse {
  is_loaded: boolean;
  model_version: string;
  threshold: number;
  auto_block_threshold: number;
  trained_at: string | null;
  model_path: string;
  metrics: {
    dataset?: {
      total_rows: number;
      benign_rows: number;
      injection_rows: number;
    };
    test?: {
      accuracy: number;
      precision: number;
      recall: number;
      f1_score: number;
      roc_auc: number;
      false_positive_rate: number;
      false_negative_rate: number;
      confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
    };
    latency_p50_ms?: number;
    latency_p95_ms?: number;
  };
}

export interface GatewayAnalyzeResponse {
  is_suspicious: boolean;
  combined_risk_score: number;
  ml_probability: number;
  ml_flagged: boolean;
  model_version: string;
  rule_hits: string[];
  ml_latency_ms: number;
  explanation: string;
}

export interface AnalyticsSummary {
  scope: "global" | "user";
  days: number;
  kpis: {
    total_requests: number;
    allowed_requests: number;
    blocked_requests: number;
    approval_required_requests: number;
    block_rate_pct: number;
    pending_approvals: number;
    flagged_threats: number;
    security_incidents: number;
    avg_risk_score: number;
    avg_latency_ms: number;
  };
  requests_over_time: Array<{
    date: string;
    allow: number;
    block: number;
    require_approval: number;
    total: number;
  }>;
  decision_breakdown: Array<{
    name: "allow" | "block" | "require_approval" | string;
    value: number;
  }>;
  tool_usage: Array<{
    tool_name: string;
    allow: number;
    block: number;
    require_approval: number;
    total: number;
  }>;
  risk_distribution: Array<{
    bucket: string;
    count: number;
  }>;
  top_triggered_rules: Array<{
    rule: string;
    count: number;
  }>;
  user_activity: Array<{
    email: string;
    role: string;
    total_requests: number;
    blocked_requests: number;
  }>;
}

export interface SecurityEventItem {
  id: string;
  tool_request_id: string | null;
  user_id: string | null;
  agent_id: string | null;
  severity: "low" | "medium" | "high" | "critical" | string;
  event_type: string;
  tool_name: string | null;
  risk_score: number;
  message: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface SecurityEventsPage {
  total: number;
  items: SecurityEventItem[];
}

export interface AuditLogItem {
  id: string;
  actor_user_id: string | null;
  actor_email: string | null;
  actor_role: string | null;
  actor_agent_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  status: "success" | "denied" | "error" | string;
  summary: string;
  event_metadata: Record<string, unknown>;
  ip_address: string | null;
  created_at: string;
}

export interface AuditLogsPage {
  total: number;
  items: AuditLogItem[];
}

export interface ThreatDetectionItem {
  id: string;
  tool_request_id: string | null;
  user_id: string | null;
  scan_stage: string;
  detector_type: string;
  model_version: string;
  is_flagged: boolean;
  ml_probability: number;
  combined_risk_score: number;
  matched_indicators: string[];
  inference_latency_ms: number;
  created_at: string;
}
