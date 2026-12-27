import { useState, type FormEvent } from "react";
import { login, rememberedDevice, rememberedEmail } from "../api";

export function Login({ onSignedIn }: { onSignedIn: (email: string) => void }) {
  const [email, setEmail] = useState(rememberedEmail());
  const [password, setPassword] = useState("");
  const [deviceUid, setDeviceUid] = useState(rememberedDevice());
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = await login(email, password, deviceUid);
      onSignedIn(result.user.email);
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : "Login failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-shell">
      <form className="login-card" onSubmit={submit}>
        <div className="login-brand">
          <span className="logo-mark" aria-hidden="true">⬡</span>
          <div>
            <h1>QuantShield</h1>
            <p>Security Operations Console</p>
          </div>
        </div>
        <label>
          Work email
          <input value={email} onChange={(e) => setEmail(e.target.value)} type="email" autoComplete="username" required />
        </label>
        <label>
          Password
          <input value={password} onChange={(e) => setPassword(e.target.value)} type="password" autoComplete="current-password" required />
        </label>
        <label>
          Registered device identifier
          <input value={deviceUid} onChange={(e) => setDeviceUid(e.target.value)} required />
          <small>RootTrust only issues a session to a device enrolled for this identity.</small>
        </label>
        {error && <p className="error" role="alert">{error}</p>}
        <button className="btn btn-primary" disabled={busy} type="submit">
          {busy ? "Authenticating…" : "Sign in"}
        </button>
        <p className="login-foot">
          Local development accounts are seeded by <code>quantshield-api</code>; see the README for the demo credentials.
        </p>
      </form>
    </div>
  );
}
