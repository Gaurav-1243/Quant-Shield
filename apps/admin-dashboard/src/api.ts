import type {
  Agent,
  Alert,
  AuditRow,
  Backup,
  CryptoKey,
  Decision,
  Device,
  Gateway,
  Overview,
  Policy,
  ProtectedFile,
  RecoveryStatus,
  Restore,
  SystemInfo,
} from "./types";

const TOKEN_KEY = "qs.token";
const DEVICE_KEY = "qs.device";
const EMAIL_KEY = "qs.email";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function token(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function rememberedEmail(): string {
  return localStorage.getItem(EMAIL_KEY) ?? "admin@quantshield.example.com";
}

export function rememberedDevice(): string {
  return localStorage.getItem(DEVICE_KEY) ?? "dev-admin-workstation";
}

export function clearSession(): void {
  localStorage.removeItem(TOKEN_KEY);
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const bearer = token();
  if (bearer) headers.set("Authorization", `Bearer ${bearer}`);
  if (init.body && !(init.body instanceof FormData)) headers.set("Content-Type", "application/json");
  const response = await fetch(`/api${path}`, { ...init, headers });
  if (response.status === 401) {
    clearSession();
  }
  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`;
    try {
      const body = await response.json();
      if (typeof body.detail === "string") detail = body.detail;
      else if (Array.isArray(body.detail)) detail = body.detail.map((d: { msg?: string }) => d.msg ?? "invalid input").join("; ");
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(response.status, detail);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export interface LoginResult {
  access_token: string;
  session_token: string;
  user: { email: string; role: string; mfa_enabled: boolean };
  expires_at: string;
}

export async function login(email: string, password: string, deviceUid: string): Promise<LoginResult> {
  const result = await request<LoginResult>("/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password, device_uid: deviceUid }),
  });
  localStorage.setItem(TOKEN_KEY, result.access_token);
  localStorage.setItem(EMAIL_KEY, email);
  localStorage.setItem(DEVICE_KEY, deviceUid);
  return result;
}

export async function logout(): Promise<void> {
  try {
    await request("/auth/logout", { method: "POST", body: JSON.stringify({}) });
  } finally {
    clearSession();
  }
}

export const getOverview = () => request<Overview>("/dashboard/overview");
export const getSystemInfo = () => request<SystemInfo>("/system/info");
export const getRecoveryStatus = () => request<RecoveryStatus>("/recovery/status");

export const listAlerts = (status = "open") =>
  request<{ items: Alert[]; counts: Record<string, number> }>(`/alerts?status=${status}&limit=200`);
export const acknowledgeAlert = (id: string) =>
  request<{ alert: Alert }>(`/alerts/${id}/acknowledge`, { method: "POST", body: JSON.stringify({ note: "acknowledged from console" }) });
export const closeAlert = (id: string) =>
  request<{ alert: Alert }>(`/alerts/${id}/close`, { method: "POST", body: JSON.stringify({ note: "closed from console" }) });
export const escalateAlert = (id: string) =>
  request<{ alert: Alert; incident: { id: string } }>(`/alerts/${id}/escalate`, { method: "POST", body: JSON.stringify({ note: "escalated from console" }) });

export const listEvents = (eventType?: string) =>
  request<{ items: Array<{ id: string; event_type: string; severity: string; message: string; occurred_at: string; source: string }> }>(
    `/events?limit=100${eventType ? `&event_type=${encodeURIComponent(eventType)}` : ""}`,
  );

export const listDecisions = () => request<{ items: Decision[] }>("/policy-decisions?limit=100");
export const listPolicies = () => request<{ items: Policy[] }>("/policies");
export const togglePolicy = (id: string) => request<{ policy: Policy }>(`/policies/${id}/toggle`, { method: "POST", body: JSON.stringify({}) });
export const simulateDecision = (payload: { user_id: string; device_uid?: string; resource: string; action: string }) =>
  request<Decision>("/access/simulate", { method: "POST", body: JSON.stringify(payload) });

export const listFiles = () => request<{ items: ProtectedFile[]; total: number }>("/files?limit=100");
export const uploadFile = (file: File, classification: string) => {
  const body = new FormData();
  body.append("file", file);
  body.append("classification", classification);
  return request<{ file: ProtectedFile }>("/files", { method: "POST", body });
};
export const verifyFile = (id: string) =>
  request<{ checks: { verified: boolean; detail?: string; [key: string]: unknown } }>(`/files/${id}/verify`, { method: "POST" });
export const tamperFile = (id: string) =>
  request<{ simulated: boolean; result: Record<string, unknown> }>(`/files/${id}/tamper`, {
    method: "POST",
    body: JSON.stringify({ mode: "ciphertext" }),
  });
export async function downloadFile(id: string, name: string): Promise<void> {
  const response = await fetch(`/api/files/${id}/download`, { headers: { Authorization: `Bearer ${token()}` } });
  if (!response.ok) throw new ApiError(response.status, "Download failed");
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  URL.revokeObjectURL(url);
}

export const listDevices = () => request<{ items: Device[]; total: number }>("/devices");
export const revokeDevice = (id: string, reason: string) =>
  request<{ device: Device; sessions_revoked: number }>(`/devices/${id}/revoke`, { method: "POST", body: JSON.stringify({ reason }) });
export const setDeviceTrust = (id: string, trustLevel: number) =>
  request<{ device: Device }>(`/devices/${id}/trust`, { method: "POST", body: JSON.stringify({ trust_level: trustLevel }) });

export const listBackups = () => request<{ items: Backup[] }>("/backups");
export const createBackup = (name: string) =>
  request<{ backup: Backup }>("/backups", { method: "POST", body: JSON.stringify({ name, scope: "protected-files" }) });
export const verifyBackup = (id: string) =>
  request<{ verification: { valid: boolean; detail: string }; backup: Backup }>(`/backups/${id}/verify`, { method: "POST" });
export const drillBackup = (id: string) => request<{ restored: boolean; target_dir: string }>(`/backups/${id}/drill`, { method: "POST" });
export const requestRestore = (id: string) =>
  request<{ restore: Restore; notice: string }>(`/backups/${id}/restore`, { method: "POST", body: JSON.stringify({ note: "requested from console" }) });
export const listRestores = () => request<{ items: Restore[] }>("/restores");
export const approveRestore = (id: string) =>
  request<{ restore: Restore }>(`/restores/${id}/approve`, { method: "POST", body: JSON.stringify({ note: "approved from console" }) });

export const listAgents = () => request<{ items: Agent[] }>("/agents");
export const revokeAgent = (id: string) =>
  request<{ agent: Agent }>(`/agents/${id}/revoke`, { method: "POST", body: JSON.stringify({ reason: "revoked from console" }) });

export const listGateways = () => request<{ items: Gateway[] }>("/gateways");
export const listKeys = () => request<{ items: CryptoKey[] }>("/keys");
export const listAudit = () => request<{ items: AuditRow[]; total: number }>("/audit?limit=100");
export const verifyAudit = () =>
  request<{ valid: boolean; checked: number; head: string; first_bad_entry: number | null; reason: string | null }>("/audit/verify");
export const listUsers = () =>
  request<{ items: Array<{ id: string; email: string; full_name: string; role: string; status: string; mfa_enabled: boolean }> }>("/users?limit=100");
