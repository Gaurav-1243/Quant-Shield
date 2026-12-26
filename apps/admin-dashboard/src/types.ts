export interface Totals {
  users: number;
  users_active: number;
  devices: number;
  devices_trusted: number;
  devices_pending: number;
  devices_revoked: number;
  active_sessions: number;
  events_24h: number;
  events_1h: number;
  open_alerts: number;
  critical_alerts: number;
  open_incidents: number;
  denied_24h: number;
  decisions_24h: number;
  protected_files: number;
  protected_versions: number;
  files_tampered: number;
  files_verified: number;
  keys_active: number;
  backups: number;
}

export interface HealthEntry {
  status: string;
  [key: string]: unknown;
}

export interface SeriesPoint {
  hour: string;
  events: number;
  high_severity: number;
}

export interface EventRow {
  id: string;
  event_type: string;
  severity: string;
  message: string;
  occurred_at: string;
  source?: string;
}

export interface AuditRow {
  id: number;
  ts: string;
  actor_type: string;
  actor_id?: string | null;
  action: string;
  resource_type: string;
  resource_id?: string | null;
  outcome: string;
}

export interface Overview {
  generated_at: string;
  totals: Totals;
  health: Record<string, HealthEntry>;
  gateways: Array<{
    node_id: string;
    name: string;
    status: string;
    last_seen_at: string | null;
    requests_served: number;
    requests_denied: number;
  }>;
  agents: Array<{
    agent_id: string;
    hostname: string;
    status: string;
    last_heartbeat_at: string | null;
    policy_version: string;
  }>;
  protection: { status: string; tampered: number; verified: number; total: number };
  backup: {
    status: string;
    last_backup: { id: string; name: string; created_at: string; verified_at: string | null; status: string } | null;
  };
  series: SeriesPoint[];
  alerts_by_severity: Record<string, number>;
  decisions_24h: Record<string, number>;
  recent_events: EventRow[];
  recent_audit: AuditRow[];
  viewer: { email: string; role: string; permissions: string[] };
}

export interface Alert {
  id: string;
  title: string;
  severity: string;
  status: string;
  rule: string;
  explanation: string;
  risk_score: number;
  event_id: string | null;
  incident_id: string | null;
  assignee?: string | null;
  created_at: string;
}

export interface Decision {
  id: string;
  user_id: string | null;
  device_id: string | null;
  resource: string;
  action: string;
  classification: string;
  decision: string;
  reasons: string[];
  obligations: Record<string, unknown>;
  risk_score: number;
  matched_policy_name?: string | null;
  latency_ms: number;
  gateway_id: string | null;
  ip_address: string | null;
  evaluated_at: string;
}

export interface Policy {
  id: string;
  name: string;
  description: string;
  version: number;
  priority: number;
  decision: string;
  resources: string[];
  actions: string[];
  roles: string[];
  enabled: boolean;
  conditions: Record<string, unknown>;
}

export interface ProtectedFile {
  id: string;
  name: string;
  classification: string;
  current_version: number;
  status: string;
  last_verified_at: string | null;
  last_integrity_status: string;
  created_at: string;
  size_bytes: number;
  sha256: string;
  key_id: string;
}

export interface Device {
  id: string;
  device_uid: string;
  name: string;
  platform: string;
  status: string;
  trust_level: number;
  attestation_type: string;
  last_seen_at?: string | null;
  owner_user_id?: string | null;
  created_at: string;
}

export interface Agent {
  agent_id: string;
  hostname: string;
  status: string;
  os_name?: string;
  last_heartbeat_at: string | null;
  policy_version: string;
  labels?: Record<string, string>;
}

export interface Gateway {
  node_id: string;
  name: string;
  status: string;
  last_seen_at: string | null;
  requests_served: number;
  requests_denied: number;
  scopes: string[];
}

export interface Backup {
  id: string;
  name: string;
  scope: string;
  file_count: number;
  size_bytes: number;
  status: string;
  created_at: string;
  verified_at: string | null;
  retention_until?: string | null;
  immutable?: boolean;
  signature_algorithm?: string;
}

export interface Restore {
  id: string;
  backup_id: string;
  requested_by: string | null;
  approved_by: string | null;
  target_path: string;
  status: string;
  started_at?: string;
  completed_at: string | null;
}

export interface CryptoKey {
  id: string;
  key_id: string;
  purpose: string;
  algorithm: string;
  status: string;
  version: number;
  use_count: number;
  created_at: string;
}

export interface SystemInfo {
  product: string;
  version: string;
  environment: string;
  python: string;
  database: string;
  fail_closed: boolean;
  require_gateway_signature: boolean;
  algorithms: Array<{
    name: string;
    family: string;
    standard: string;
    availability: string;
    notes: string;
  }>;
}

export interface RecoveryStatus {
  backups: number;
  verified: number;
  pending_restores: number;
  completed_restores: number;
  failed_restores: number;
  immutable: boolean;
  storage_dir: string;
  limitations: string;
  last_drill_at: string | null;
}
