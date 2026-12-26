import { useEffect, useState } from "react";
import {
  approveRestore,
  createBackup,
  drillBackup,
  getRecoveryStatus,
  listBackups,
  listRestores,
  requestRestore,
  verifyBackup,
} from "../api";
import type { Backup, RecoveryStatus, Restore } from "../types";
import { Badge, Card, ConfirmButton, Empty, Timestamp } from "./ui";

export function Recovery({ canWrite, canApprove }: { canWrite: boolean; canApprove: boolean }) {
  const [backups, setBackups] = useState<Backup[]>([]);
  const [restores, setRestores] = useState<Restore[]>([]);
  const [status, setStatus] = useState<RecoveryStatus | null>(null);
  const [name, setName] = useState("");
  const [message, setMessage] = useState<string | null>(null);

  async function reload() {
    const [backupData, restoreData, statusData] = await Promise.all([listBackups(), listRestores(), getRecoveryStatus()]);
    setBackups(backupData.items);
    setRestores(restoreData.items);
    setStatus(statusData);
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
      {status && (
        <div className="stat-grid">
          <div className="stat"><div className="stat-value">{status.backups}</div><div className="stat-label">Backups</div><div className="stat-hint">{status.verified} verified</div></div>
          <div className="stat"><div className="stat-value">{status.pending_restores}</div><div className="stat-label">Awaiting approval</div></div>
          <div className="stat"><div className="stat-value">{status.completed_restores}</div><div className="stat-label">Completed restores</div><div className="stat-hint">{status.failed_restores} failed</div></div>
          <div className="stat"><div className="stat-value">{status.last_drill_at ? new Date(status.last_drill_at).toLocaleDateString() : "never"}</div><div className="stat-label">Last drill</div></div>
        </div>
      )}

      {canWrite && (
        <div className="upload-bar">
          <label>
            Backup name
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="nightly-2026-12-26" />
          </label>
          <button
            className="btn btn-primary"
            type="button"
            disabled={name.trim().length < 3}
            onClick={() => void act(async () => { await createBackup(name.trim()); setName(""); }, "Backup created and manifest signed")}
          >
            Create backup
          </button>
          {message && <span className="muted">{message}</span>}
        </div>
      )}
      {!canWrite && message && <p className="muted">{message}</p>}

      <Card title="Backups">
        {backups.length === 0 ? (
          <Empty>No backups yet.</Empty>
        ) : (
          <table className="table table-wide">
            <thead>
              <tr>
                <th>Name</th>
                <th>Scope</th>
                <th>Files</th>
                <th>Status</th>
                <th>Signature</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {backups.map((backup) => (
                <tr key={backup.id}>
                  <td><strong>{backup.name}</strong></td>
                  <td>{backup.scope}</td>
                  <td>{backup.file_count}</td>
                  <td><Badge value={backup.status} /></td>
                  <td>{backup.signature_algorithm ?? "ML-DSA-65"}</td>
                  <td><Timestamp value={backup.created_at} /></td>
                  <td className="row-actions">
                    <button
                      className="btn btn-small"
                      type="button"
                      onClick={() => void act(() => verifyBackup(backup.id), `${backup.name}: signature and archive authenticated`)}
                    >
                      Verify
                    </button>
                    {canWrite && (
                      <button className="btn btn-small" type="button" onClick={() => void act(() => drillBackup(backup.id), `${backup.name}: drill restored into a disposable directory`)}>
                        Drill
                      </button>
                    )}
                    {canWrite && (
                      <ConfirmButton
                        label="Request restore"
                        confirmLabel="Request restore?"
                        onConfirm={() => act(() => requestRestore(backup.id), "Restore requested — a second operator must approve it")}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <Card title="Restore operations" actions={<span className="muted">separation of duties: the requester can never approve</span>}>
        {restores.length === 0 ? (
          <Empty>No restore operations requested.</Empty>
        ) : (
          <table className="table table-wide">
            <thead>
              <tr>
                <th>Status</th>
                <th>Backup</th>
                <th>Target</th>
                <th>Requested by</th>
                <th>Approved by</th>
                <th>Completed</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {restores.map((restore) => (
                <tr key={restore.id}>
                  <td><Badge value={restore.status} /></td>
                  <td className="mono small">{restore.backup_id.slice(0, 8)}</td>
                  <td className="mono small">{restore.target_path}</td>
                  <td className="mono small">{restore.requested_by?.slice(0, 8) ?? "system"}</td>
                  <td className="mono small">{restore.approved_by?.slice(0, 8) ?? "—"}</td>
                  <td><Timestamp value={restore.completed_at} /></td>
                  <td>
                    {canApprove && restore.status === "pending_approval" && (
                      <ConfirmButton label="Approve" confirmLabel="Approve & execute?" onConfirm={() => act(() => approveRestore(restore.id), "Restore approved and executed")} />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      {status && (
        <Card title="Documented limitations">
          <p className="muted">{status.limitations}</p>
          <p className="muted mono small">storage: {status.storage_dir}</p>
        </Card>
      )}
    </div>
  );
}
