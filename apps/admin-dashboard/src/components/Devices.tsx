import { useEffect, useState } from "react";
import { listAgents, listDevices, listGateways, revokeAgent, revokeDevice, setDeviceTrust } from "../api";
import type { Agent, Device, Gateway } from "../types";
import { Badge, Card, ConfirmButton, Empty, Timestamp } from "./ui";

export function Devices({ canWrite }: { canWrite: boolean }) {
  const [devices, setDevices] = useState<Device[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [gateways, setGateways] = useState<Gateway[]>([]);
  const [message, setMessage] = useState<string | null>(null);

  async function reload() {
    const [deviceData, agentData, gatewayData] = await Promise.all([listDevices(), listAgents(), listGateways()]);
    setDevices(deviceData.items);
    setAgents(agentData.items);
    setGateways(gatewayData.items);
  }
  useEffect(() => {
    void reload();
  }, []);

  async function act(work: () => Promise<unknown>, note: string) {
    try {
      await work();
      setMessage(note);
      await reload();
    } catch (exc) {
      setMessage(exc instanceof Error ? exc.message : "Action failed");
    }
  }

  return (
    <div className="stack">
      {message && <p className="muted">{message}</p>}
      <Card title={`Devices (${devices.length})`}>
        {devices.length === 0 ? (
          <Empty>No devices enrolled.</Empty>
        ) : (
          <table className="table table-wide">
            <thead>
              <tr>
                <th>Device</th>
                <th>Platform</th>
                <th>Status</th>
                <th>Trust</th>
                <th>Attestation</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((device) => (
                <tr key={device.id}>
                  <td>
                    <strong>{device.name}</strong>
                    <div className="muted small mono">{device.device_uid}</div>
                  </td>
                  <td>{device.platform}</td>
                  <td><Badge value={device.status} /></td>
                  <td>{device.trust_level}</td>
                  <td>{device.attestation_type}</td>
                  <td><Timestamp value={device.created_at} /></td>
                  <td className="row-actions">
                    {canWrite && device.status !== "revoked" && (
                      <>
                        <button className="btn btn-small" type="button" onClick={() => void act(() => setDeviceTrust(device.id, 70), `${device.name} trust raised to 70`)}>
                          Trust 70
                        </button>
                        <ConfirmButton
                          label="Revoke"
                          confirmLabel="Revoke device?"
                          onConfirm={() => act(() => revokeDevice(device.id, "revoked from console"), `${device.name} revoked`)}
                        />
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <Card title={`Server agents (${agents.length})`} actions={<span className="muted">Linux agent telemetry: FIM, inventory, scanning, signed heartbeats</span>}>
        {agents.length === 0 ? (
          <Empty>No server agents enrolled. Enrol one with <code>quantshield-agent</code>.</Empty>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Host</th>
                <th>Status</th>
                <th>Policy version</th>
                <th>Last heartbeat</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {agents.map((agent) => (
                <tr key={agent.agent_id}>
                  <td className="mono">{agent.hostname}</td>
                  <td><Badge value={agent.status} /></td>
                  <td>{agent.policy_version}</td>
                  <td><Timestamp value={agent.last_heartbeat_at} /></td>
                  <td>
                    {canWrite && agent.status !== "revoked" && (
                      <ConfirmButton label="Revoke" confirmLabel="Revoke agent?" onConfirm={() => act(() => revokeAgent(agent.agent_id), `${agent.hostname} revoked`)} />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <Card title="Gateways">
        <table className="table">
          <thead>
            <tr>
              <th>Node</th>
              <th>Status</th>
              <th>Scopes</th>
              <th>Served</th>
              <th>Denied</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {gateways.map((gateway) => (
              <tr key={gateway.node_id}>
                <td className="mono">{gateway.node_id}</td>
                <td><Badge value={gateway.status} /></td>
                <td className="small">{gateway.scopes.join(", ")}</td>
                <td>{gateway.requests_served}</td>
                <td>{gateway.requests_denied}</td>
                <td><Timestamp value={gateway.last_seen_at} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
