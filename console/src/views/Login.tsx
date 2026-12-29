import { useState, type FormEvent } from "react";
import { api, login } from "../api";
import type { User } from "../types";

interface LoginProps {
  onLoggedIn: (user: User) => void;
}

export function Login({ onLoggedIn }: LoginProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const result = await login(username.trim(), password);
      setPassword("");
      onLoggedIn(result.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-brand">
          <span className="brand-mark brand-mark-large" aria-hidden="true">
            A
          </span>
          <div>
            <h1>Cerebrus — AEGIS Console</h1>
            <p className="muted">Evidence-first red-team control plane. Authorized use only.</p>
          </div>
        </div>
        <form onSubmit={submit} className="form-stack">
          <label>
            <span>Username</span>
            <input
              autoComplete="username"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              required
              minLength={3}
              maxLength={64}
              autoFocus
            />
          </label>
          <label>
            <span>Password</span>
            <input
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
          </label>
          {error ? (
            <div className="state state-error" role="alert">
              {error}
            </div>
          ) : null}
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>
        <p className="login-note">
          Sessions last 12 hours and are stored in this tab only. Logins are rate limited. Ask an
          administrator for an account when the server has no bootstrap admin.
        </p>
      </div>
    </div>
  );
}

export async function fetchHealth(): Promise<{ status?: string; version?: string } | null> {
  try {
    return await api("/healthz");
  } catch {
    return null;
  }
}
