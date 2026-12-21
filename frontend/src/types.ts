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
  decision: "allow" | "block" | string;
  risk_score: number;
  rule_hits: string[];
  reason: string;
  output_warning: boolean;
  output_findings: string[];
  latency_ms: number;
  result: unknown;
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
  rule_hits: string[];
  output_warning: boolean;
  reason: string;
  source: string;
  latency_ms: number;
  created_at: string;
}
