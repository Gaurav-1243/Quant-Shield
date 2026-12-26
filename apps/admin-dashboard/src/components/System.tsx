import { useEffect, useState } from "react";
import { getOverview, getSystemInfo, listKeys, listUsers } from "../api";
import type { CryptoKey, Overview, SystemInfo } from "../types";
import { Badge, Card, Timestamp } from "./ui";

export function System() {
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [keys, setKeys] = useState<CryptoKey[]>([]);
  const [users, setUsers] = useState<Array<{ id: string; email: string; role: string; status: string; mfa_enabled: boolean }>>([]);
  const [overview, setOverview] = useState<Overview | null>(null);

  useEffect(() => {
    void (async () => {
      const [systemInfo, keyData, userData, overviewData] = await Promise.all([
        getSystemInfo(),
        listKeys(),
        listUsers(),
        getOverview(),
      ]);
      setInfo(systemInfo);
      setKeys(keyData.items);
      setUsers(userData.items);
      setOverview(overviewData);
    })();
  }, []);

  return (
    <div className="stack">
      <Card title="Deployment">
        {info ? (
          <dl className="facts">
            <dt>Product</dt><dd>{info.product} {info.version}</dd>
            <dt>Environment</dt><dd>{info.environment}</dd>
            <dt>Python</dt><dd className="mono">{info.python}</dd>
            <dt>Database</dt><dd className="mono">{info.database}</dd>
            <dt>Gateway fail-closed</dt><dd>{info.fail_closed ? "enabled" : "disabled"}</dd>
            <dt>Signed machine requests</dt><dd>{info.require_gateway_signature ? "required" : "optional"}</dd>
          </dl>
        ) : (
          <p className="muted">Loading…</p>
        )}
      </Card>

      <Card title="Post-quantum cryptography">
        <table className="table">
          <thead>
            <tr>
              <th>Algorithm</th>
              <th>Family</th>
              <th>Standard</th>
              <th>Availability</th>
              <th>Notes</th>
            </tr>
          </thead>
          <tbody>
            {(info?.algorithms ?? []).map((algorithm) => (
              <tr key={algorithm.name}>
                <td className="mono">{algorithm.name}</td>
                <td>{algorithm.family}</td>
                <td>{algorithm.standard}</td>
                <td><Badge value={algorithm.availability} /></td>
                <td className="small">{algorithm.notes}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>

      <Card title="Key inventory">
        <table className="table">
          <thead>
            <tr>
              <th>Key</th>
              <th>Purpose</th>
              <th>Algorithm</th>
              <th>Status</th>
              <th>Uses</th>
              <th>Created</th>
            </tr>
          </thead>
          <tbody>
            {keys.map((key) => (
              <tr key={key.id}>
                <td className="mono small">{key.key_id}</td>
                <td>{key.purpose}</td>
                <td>{key.algorithm}</td>
                <td><Badge value={key.status} /></td>
                <td>{key.use_count}</td>
                <td><Timestamp value={key.created_at} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>

      <Card title="Identities">
        <table className="table">
          <thead>
            <tr>
              <th>Email</th>
              <th>Role</th>
              <th>Status</th>
              <th>MFA</th>
            </tr>
          </thead>
          <tbody>
            {users.map((user) => (
              <tr key={user.id}>
                <td>{user.email}</td>
                <td>{user.role}</td>
                <td><Badge value={user.status} /></td>
                <td>{user.mfa_enabled ? "enrolled" : "not enrolled"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>

      {overview && (
        <Card title="Known limitations of this build">
          <ul className="bullets">
            <li>SLH-DSA (FIPS 205) is reported as unavailable by the crypto adapter inventory and is never faked.</li>
            <li>TPM2 attestation quotes are recorded but the quote signature is not validated on this build.</li>
            <li>SQLite is used for the local deployment; the schema is portable to PostgreSQL but has only been exercised end-to-end on SQLite here.</li>
            <li>Backups are encrypted, signed and read-only on disk, but this is not WORM storage and is not ransomware-proof.</li>
            <li>Anomaly scores are advisory signals for analysts, not proof of compromise.</li>
          </ul>
        </Card>
      )}
    </div>
  );
}
