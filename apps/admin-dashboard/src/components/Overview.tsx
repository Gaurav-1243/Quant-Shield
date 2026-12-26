import type { Overview as OverviewData } from "../types";
import { Badge, Card, EventChart, Stat, Timestamp } from "./ui";

export function Overview({ data }: { data: OverviewData }) {
  const { totals, health, protection, gateways } = data;
  return (
    <div className="stack">
      <div className="stat-grid">
        <Stat label="Open alerts" value={totals.open_alerts} hint={`${totals.critical_alerts} critical`} tone={totals.critical_alerts > 0 ? "bad" : totals.open_alerts > 0 ? "warn" : "good"} />
        <Stat label="Decisions (24h)" value={totals.decisions_24h} hint={`${totals.denied_24h} denied or quarantined`} />
        <Stat label="Protected files" value={totals.protected_files} hint={`${protection.tampered} require attention`} tone={protection.tampered > 0 ? "bad" : "good"} />
        <Stat label="Trusted devices" value={totals.devices_trusted} hint={`${totals.devices_pending} pending · ${totals.devices_revoked} revoked`} />
        <Stat label="Active sessions" value={totals.active_sessions} hint={`${totals.users_active} active identities`} />
        <Stat label="Events (24h)" value={totals.events_24h} hint={`${totals.events_1h} in the last hour`} />
      </div>

      <Card title="Security events · last 24 hours" actions={<span className="muted">bar height = events, red overlay = high severity</span>}>
        <EventChart series={data.series} />
      </Card>

      <div className="two-col">
        <Card title="Component health">
          <ul className="health-list">
            {Object.entries(health).map(([name, entry]) => (
              <li key={name}>
                <span className="health-name">{name.replace(/_/g, " ")}</span>
                <Badge value={String(entry.status)} />
                {name === "audit_chain" && <span className="muted small">{String((entry as { checked?: number }).checked ?? "")} entries checked</span>}
              </li>
            ))}
          </ul>
        </Card>

        <Card title="Enforcement endpoints">
          {gateways.length === 0 ? (
            <p className="empty">No gateway has registered yet. Start the gateway to enforce traffic.</p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>Gateway</th>
                  <th>Status</th>
                  <th>Served</th>
                  <th>Denied</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {gateways.map((gateway) => (
                  <tr key={gateway.node_id}>
                    <td>{gateway.name}</td>
                    <td><Badge value={gateway.status} /></td>
                    <td>{gateway.requests_served}</td>
                    <td>{gateway.requests_denied}</td>
                    <td><Timestamp value={gateway.last_seen_at} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>

      <div className="two-col">
        <Card title="Recent security events">
          <table className="table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Severity</th>
                <th>Message</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {data.recent_events.map((event) => (
                <tr key={event.id}>
                  <td className="mono">{event.event_type}</td>
                  <td><Badge value={event.severity} /></td>
                  <td>{event.message}</td>
                  <td><Timestamp value={event.occurred_at} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>

        <Card title="Audit trail (hash-chained)">
          <table className="table">
            <thead>
              <tr>
                <th>#</th>
                <th>Action</th>
                <th>Actor</th>
                <th>Outcome</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {data.recent_audit.map((entry) => (
                <tr key={entry.id}>
                  <td>{entry.id}</td>
                  <td className="mono">{entry.action}</td>
                  <td>{entry.actor_type}</td>
                  <td><Badge value={entry.outcome} /></td>
                  <td><Timestamp value={entry.ts} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      </div>

      <Card title="Backup posture">
        <p>
          Status: <Badge value={data.backup.status} />
          {data.backup.last_backup ? (
            <>
              {" "}· latest backup <strong>{data.backup.last_backup.name}</strong> created <Timestamp value={data.backup.last_backup.created_at} />,
              verified: {data.backup.last_backup.verified_at ? "yes" : "no"}.
            </>
          ) : (
            " · create a backup from the Recovery tab to enable restore workflows."
          )}
        </p>
        <p className="muted">Backups are encrypted and signed; this deployment is not WORM storage and is not ransomware-proof.</p>
      </Card>
    </div>
  );
}
