import { useEffect, useState } from "react";
import { listAudit, verifyAudit } from "../api";
import type { AuditRow } from "../types";
import { Badge, Card, Empty, Timestamp } from "./ui";

export function Audit() {
  const [entries, setEntries] = useState<AuditRow[]>([]);
  const [chain, setChain] = useState<{ valid: boolean; checked: number; head: string; first_bad_entry: number | null; reason: string | null } | null>(null);

  useEffect(() => {
    void (async () => {
      const [audit, verification] = await Promise.all([listAudit(), verifyAudit()]);
      setEntries(audit.items);
      setChain(verification);
    })();
  }, []);

  return (
    <div className="stack">
      <Card title="Hash-chain verification">
        {chain ? (
          <p>
            <Badge value={chain.valid ? "intact" : "broken"} /> {chain.checked} entries checked
            {chain.valid ? ` · head ${chain.head.slice(0, 16)}…` : ` · first bad entry #${chain.first_bad_entry} (${chain.reason})`}
          </p>
        ) : (
          <p className="muted">Verifying…</p>
        )}
        <p className="muted">
          Each entry stores the hash of its own payload plus the previous entry hash. Modifying, deleting or reordering an entry invalidates every
          later hash — tampering is detectable, not impossible.
        </p>
      </Card>

      <Card title="Audit log (latest 100)">
        {entries.length === 0 ? (
          <Empty>No audit entries yet.</Empty>
        ) : (
          <table className="table table-wide">
            <thead>
              <tr>
                <th>#</th>
                <th>When</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Resource</th>
                <th>Outcome</th>
                <th>Entry hash</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => (
                <tr key={entry.id}>
                  <td>{entry.id}</td>
                  <td><Timestamp value={entry.ts} /></td>
                  <td>
                    {entry.actor_type}
                    {entry.actor_id && <div className="muted small mono">{entry.actor_id.slice(0, 8)}</div>}
                  </td>
                  <td className="mono small">{entry.action}</td>
                  <td className="small">{entry.resource_type}</td>
                  <td><Badge value={entry.outcome} /></td>
                  <td className="mono small">{String((entry as unknown as { entry_hash?: string }).entry_hash ?? "").slice(0, 12)}…</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
