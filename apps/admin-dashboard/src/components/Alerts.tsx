import { useState } from "react";
import { acknowledgeAlert, closeAlert, escalateAlert, listAlerts } from "../api";
import type { Alert } from "../types";
import { Badge, ConfirmButton, Empty, Timestamp } from "./ui";

export function Alerts({ canWrite, onChanged }: { canWrite: boolean; onChanged: () => void }) {
  const [alerts, setAlerts] = useState<Alert[] | null>(null);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [status, setStatus] = useState("open");
  const [message, setMessage] = useState<string | null>(null);

  async function load(nextStatus = status) {
    setStatus(nextStatus);
    const data = await listAlerts(nextStatus);
    setAlerts(data.items);
    setCounts(data.counts);
  }
  if (alerts === null) void load();

  async function act(action: (id: string) => Promise<unknown>, id: string, label: string) {
    try {
      await action(id);
      setMessage(label);
      await load();
      onChanged();
    } catch (exc) {
      setMessage(exc instanceof Error ? exc.message : "Action failed");
    }
  }

  return (
    <div className="stack">
      <div className="toolbar">
        {["open", "acknowledged", "escalated", "closed"].map((value) => (
          <button key={value} className={`chip ${status === value ? "chip-active" : ""}`} onClick={() => void load(value)} type="button">
            {value} {counts[value] !== undefined ? `(${counts[value]})` : ""}
          </button>
        ))}
        <button className="btn btn-small" onClick={() => void load()} type="button">Refresh</button>
        {message && <span className="muted">{message}</span>}
      </div>

      {alerts && alerts.length === 0 && <Empty>No {status} alerts.</Empty>}
      {alerts && alerts.length > 0 && (
        <table className="table table-wide">
          <thead>
            <tr>
              <th>Rule</th>
              <th>Alert</th>
              <th>Severity</th>
              <th>Risk</th>
              <th>Status</th>
              <th>Raised</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {alerts.map((alert) => (
              <tr key={alert.id}>
                <td className="mono">{alert.rule}</td>
                <td>
                  <strong>{alert.title}</strong>
                  <div className="muted small">{alert.explanation}</div>
                </td>
                <td><Badge value={alert.severity} /></td>
                <td>{alert.risk_score.toFixed(0)}</td>
                <td><Badge value={alert.status} /></td>
                <td><Timestamp value={alert.created_at} /></td>
                <td className="row-actions">
                  {canWrite && alert.status === "open" && (
                    <button className="btn btn-small" type="button" onClick={() => void act(acknowledgeAlert, alert.id, "Alert acknowledged")}>
                      Acknowledge
                    </button>
                  )}
                  {canWrite && alert.status !== "closed" && alert.status !== "escalated" && (
                    <ConfirmButton label="Escalate" confirmLabel="Open incident?" onConfirm={() => act(escalateAlert, alert.id, "Incident opened")} />
                  )}
                  {canWrite && alert.status !== "closed" && (
                    <ConfirmButton label="Close" confirmLabel="Close alert?" onConfirm={() => act(closeAlert, alert.id, "Alert closed")} />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
