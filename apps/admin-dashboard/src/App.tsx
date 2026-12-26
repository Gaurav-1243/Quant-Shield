import { useCallback, useEffect, useState } from "react";
import { ApiError, clearSession, getOverview, logout, rememberedEmail, token } from "./api";
import type { Overview } from "./types";
import { Alerts } from "./components/Alerts";
import { Audit } from "./components/Audit";
import { Decisions } from "./components/Decisions";
import { Devices } from "./components/Devices";
import { Files } from "./components/Files";
import { Login } from "./components/Login";
import { Overview as OverviewPage } from "./components/Overview";
import { Recovery } from "./components/Recovery";
import { System } from "./components/System";
import { Empty } from "./components/ui";

type Tab = "overview" | "alerts" | "access" | "files" | "devices" | "recovery" | "audit" | "system";

const TABS: Array<{ id: Tab; label: string; permission?: string }> = [
  { id: "overview", label: "Overview" },
  { id: "alerts", label: "Alerts & incidents", permission: "alerts:read" },
  { id: "access", label: "Access & policies", permission: "policies:read" },
  { id: "files", label: "Protected data", permission: "files:read" },
  { id: "devices", label: "Devices & gateways", permission: "devices:read" },
  { id: "recovery", label: "Recovery", permission: "backups:read" },
  { id: "audit", label: "Audit trail", permission: "audit:read" },
  { id: "system", label: "System", permission: "keys:read" },
];

export default function App() {
  const [signedIn, setSignedIn] = useState<boolean>(Boolean(token()));
  const [overview, setOverview] = useState<Overview | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [email, setEmail] = useState(rememberedEmail());

  const refresh = useCallback(async () => {
    setRefreshing(true);
    try {
      const data = await getOverview();
      setOverview(data);
      setError(null);
    } catch (exc) {
      if (exc instanceof ApiError && exc.status === 401) {
        setSignedIn(false);
      } else {
        setError(exc instanceof Error ? exc.message : "Unable to load dashboard data");
      }
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    if (signedIn) void refresh();
  }, [signedIn, refresh]);

  if (!signedIn) {
    return (
      <Login
        onSignedIn={(who) => {
          setEmail(who);
          setSignedIn(true);
        }}
      />
    );
  }

  const permissions = new Set(overview?.viewer.permissions ?? []);
  const can = (permission?: string) => !permission || permissions.has(permission);

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <span className="logo-mark" aria-hidden="true">⬡</span>
          <div>
            <strong>QuantShield</strong>
            <span className="muted small">Security Operations Console</span>
          </div>
        </div>
        <nav className="tabs" aria-label="Sections">
          {TABS.filter((entry) => can(entry.permission)).map((entry) => (
            <button
              key={entry.id}
              type="button"
              className={`tab ${tab === entry.id ? "tab-active" : ""}`}
              onClick={() => setTab(entry.id)}
            >
              {entry.label}
            </button>
          ))}
        </nav>
        <div className="user-box">
          <span className="muted small">{overview?.viewer.email ?? email} · {overview?.viewer.role ?? "…"}</span>
          <button className="btn btn-small" type="button" onClick={() => void refresh()} disabled={refreshing}>
            {refreshing ? "Refreshing…" : "Refresh"}
          </button>
          <button
            className="btn btn-small"
            type="button"
            onClick={() => {
              void logout().finally(() => {
                clearSession();
                setOverview(null);
                setSignedIn(false);
              });
            }}
          >
            Sign out
          </button>
        </div>
      </header>

      <main className="content">
        {error && <p className="error" role="alert">{error}</p>}
        {!overview && !error && <Empty>Loading dashboard…</Empty>}
        {overview && tab === "overview" && <OverviewPage data={overview} />}
        {overview && tab === "alerts" && <Alerts canWrite={permissions.has("alerts:write")} onChanged={() => void refresh()} />}
        {overview && tab === "access" && <Decisions canWrite={permissions.has("policies:write")} />}
        {overview && tab === "files" && <Files canWrite={permissions.has("files:write")} isAdmin={overview.viewer.role === "admin"} />}
        {overview && tab === "devices" && <Devices canWrite={permissions.has("devices:write")} />}
        {overview && tab === "recovery" && (
          <Recovery canWrite={permissions.has("backups:write")} canApprove={permissions.has("recovery:approve")} />
        )}
        {overview && tab === "audit" && <Audit />}
        {overview && tab === "system" && <System />}
      </main>

      <footer className="footer">
        <span>QuantShield 0.9.0 · {overview?.generated_at ? `data as of ${new Date(overview.generated_at).toLocaleTimeString()}` : "local deployment"}</span>
        <span className="muted">No claim of unbreakable security: decisions, detections and backups are auditable, not absolute.</span>
      </footer>
    </div>
  );
}
