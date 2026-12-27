import { useEffect, useState } from "react";
import { listDecisions, listPolicies, simulateDecision, togglePolicy } from "../api";
import type { Decision, Policy } from "../types";
import { Badge, Card, Empty, Timestamp } from "./ui";

export function Decisions({ canWrite }: { canWrite: boolean }) {
  const [decisions, setDecisions] = useState<Decision[]>([]);
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [form, setForm] = useState({ user_id: "", device_uid: "", resource: "documents/handbook", action: "read" });
  const [result, setResult] = useState<Decision | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      const [decisionData, policyData] = await Promise.all([listDecisions(), listPolicies()]);
      setDecisions(decisionData.items);
      setPolicies(policyData.items);
    })();
  }, []);

  async function simulate() {
    setError(null);
    try {
      const decision = await simulateDecision({
        user_id: form.user_id.trim(),
        device_uid: form.device_uid.trim() || undefined,
        resource: form.resource.trim(),
        action: form.action,
      });
      setResult(decision);
      setDecisions((current) => [decision, ...current].slice(0, 100));
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : "Simulation failed");
    }
  }

  async function flip(policy: Policy) {
    const data = await togglePolicy(policy.id);
    setPolicies((current) => current.map((item) => (item.id === policy.id ? data.policy : item)));
  }

  return (
    <div className="stack">
      <Card title="What-if evaluation" actions={<span className="muted">Runs the real AccessGuard engine and records the decision</span>}>
        <div className="form-grid">
          <label>
            User ID
            <input value={form.user_id} onChange={(e) => setForm({ ...form, user_id: e.target.value })} placeholder="user UUID" />
          </label>
          <label>
            Device UID (optional)
            <input value={form.device_uid} onChange={(e) => setForm({ ...form, device_uid: e.target.value })} placeholder="dev-xxxx" />
          </label>
          <label>
            Resource
            <input value={form.resource} onChange={(e) => setForm({ ...form, resource: e.target.value })} />
          </label>
          <label>
            Action
            <select value={form.action} onChange={(e) => setForm({ ...form, action: e.target.value })}>
              {["read", "list", "write", "delete", "export"].map((action) => (
                <option key={action} value={action}>{action}</option>
              ))}
            </select>
          </label>
        </div>
        <button className="btn btn-primary" type="button" onClick={() => void simulate()} disabled={!form.user_id.trim()}>
          Evaluate decision
        </button>
        {error && <p className="error">{error}</p>}
        {result && (
          <div className="result-box">
            <p>
              <Badge value={result.decision} /> risk {result.risk_score.toFixed(1)} · {result.latency_ms.toFixed(1)} ms
              {result.matched_policy_name ? ` · matched “${result.matched_policy_name}”` : ""}
            </p>
            <ul>
              {result.reasons.map((reason, index) => (
                <li key={index}>{reason}</li>
              ))}
            </ul>
          </div>
        )}
      </Card>

      <Card title="Policies" actions={<span className="muted">priority order, lower number first</span>}>
        {policies.length === 0 ? (
          <Empty>No policies defined.</Empty>
        ) : (
          <table className="table table-wide">
            <thead>
              <tr>
                <th>Priority</th>
                <th>Name</th>
                <th>Decision</th>
                <th>Resources</th>
                <th>Roles</th>
                <th>Enabled</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {policies.map((policy) => (
                <tr key={policy.id}>
                  <td>{policy.priority}</td>
                  <td>
                    <strong>{policy.name}</strong>
                    <div className="muted small">{policy.description}</div>
                  </td>
                  <td><Badge value={policy.decision} /></td>
                  <td className="mono small">{policy.resources.join(", ")}</td>
                  <td>{policy.roles.length ? policy.roles.join(", ") : "any"}</td>
                  <td><Badge value={policy.enabled ? "enabled" : "disabled"} /></td>
                  <td>
                    {canWrite && (
                      <button className="btn btn-small" type="button" onClick={() => void flip(policy)}>
                        {policy.enabled ? "Disable" : "Enable"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <Card title="Recent decisions">
        {decisions.length === 0 ? (
          <Empty>No decisions recorded yet.</Empty>
        ) : (
          <table className="table table-wide">
            <thead>
              <tr>
                <th>Decision</th>
                <th>Resource</th>
                <th>Action</th>
                <th>Risk</th>
                <th>Latency</th>
                <th>Gateway</th>
                <th>Reason</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {decisions.map((decision) => (
                <tr key={decision.id}>
                  <td><Badge value={decision.decision} /></td>
                  <td className="mono">{decision.resource}</td>
                  <td>{decision.action}</td>
                  <td>{decision.risk_score.toFixed(0)}</td>
                  <td>{decision.latency_ms.toFixed(1)} ms</td>
                  <td>{decision.gateway_id ?? "console"}</td>
                  <td className="small">{decision.reasons[0] ?? ""}</td>
                  <td><Timestamp value={decision.evaluated_at} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
