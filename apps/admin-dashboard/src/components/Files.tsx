import { useEffect, useState, type FormEvent } from "react";
import { downloadFile, listFiles, tamperFile, uploadFile, verifyFile } from "../api";
import type { ProtectedFile } from "../types";
import { Badge, ConfirmButton, Empty, Timestamp } from "./ui";

export function Files({ canWrite, isAdmin }: { canWrite: boolean; isAdmin: boolean }) {
  const [files, setFiles] = useState<ProtectedFile[]>([]);
  const [classification, setClassification] = useState("internal");
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function reload() {
    const data = await listFiles();
    setFiles(data.items);
  }
  useEffect(() => {
    void reload();
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const input = event.currentTarget.elements.namedItem("file") as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    setBusy(true);
    try {
      await uploadFile(file, classification);
      setMessage(`Protected ${file.name} with a DataGuard envelope`);
      input.value = "";
      await reload();
    } catch (exc) {
      setMessage(exc instanceof Error ? exc.message : "Upload failed");
    } finally {
      setBusy(false);
    }
  }

  async function verify(file: ProtectedFile) {
    try {
      const data = await verifyFile(file.id);
      setMessage(`${file.name}: ${data.checks.verified ? "integrity verified" : "INTEGRITY FAILURE"}`);
      await reload();
    } catch (exc) {
      setMessage(exc instanceof Error ? exc.message : "Verification failed");
    }
  }

  async function tamper(file: ProtectedFile) {
    try {
      await tamperFile(file.id);
      const data = await verifyFile(file.id);
      setMessage(`${file.name}: tampering detected — ${data.checks.verified ? "not detected (unexpected)" : "verification failed as expected"}`);
      await reload();
    } catch (exc) {
      setMessage(exc instanceof Error ? exc.message : "Tamper demonstration failed");
    }
  }

  return (
    <div className="stack">
      {canWrite && (
        <form className="upload-bar" onSubmit={submit}>
          <label>
            Protect a file
            <input type="file" name="file" required />
          </label>
          <label>
            Classification
            <select value={classification} onChange={(e) => setClassification(e.target.value)}>
              {["public", "internal", "confidential", "restricted"].map((value) => (
                <option key={value} value={value}>{value}</option>
              ))}
            </select>
          </label>
          <button className="btn btn-primary" type="submit" disabled={busy}>{busy ? "Encrypting…" : "Upload & encrypt"}</button>
          {message && <span className="muted">{message}</span>}
        </form>
      )}
      {!canWrite && message && <p className="muted">{message}</p>}

      {files.length === 0 ? (
        <Empty>No protected files yet.</Empty>
      ) : (
        <table className="table table-wide">
          <thead>
            <tr>
              <th>Name</th>
              <th>Classification</th>
              <th>Version</th>
              <th>Integrity</th>
              <th>Size</th>
              <th>Verified</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {files.map((file) => (
              <tr key={file.id}>
                <td>
                  <strong>{file.name}</strong>
                  <div className="muted small mono">{file.key_id}</div>
                </td>
                <td><Badge value={file.classification} /></td>
                <td>v{file.current_version}</td>
                <td><Badge value={file.last_integrity_status} /></td>
                <td>{file.size_bytes} B</td>
                <td><Timestamp value={file.last_verified_at} /></td>
                <td className="row-actions">
                  <button className="btn btn-small" type="button" onClick={() => void verify(file)}>Verify</button>
                  <button className="btn btn-small" type="button" onClick={() => void downloadFile(file.id, file.name)}>Download</button>
                  {isAdmin && (
                    <ConfirmButton
                      label="Tamper demo"
                      confirmLabel="Corrupt ciphertext?"
                      onConfirm={() => tamper(file)}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {isAdmin && <p className="muted">The tamper demonstration flips bytes in the stored ciphertext only; it is an isolated integrity test, not an attack tool.</p>}
    </div>
  );
}
