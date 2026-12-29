import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, errorText, post } from "../api";
import { formatTime, shortId } from "../lib/lifecycle";
import type { Doc, Paged, Role, User } from "../types";
import { Badge, Empty, ErrorBox, JsonBlock, Loading } from "../components/ui";

const ROLES: Role[] = ["viewer", "operator", "approver", "admin"];

interface AdminViewProps {
  user: User;
}

/** Admin-only user and API token management. Raw tokens are shown once. */
export function AdminView({ user }: AdminViewProps) {
  if (user.role !== "admin") {
    return (
      <section>
        <div className="page-head">
          <div>
            <h1>Users and tokens</h1>
            <p className="muted">Multi-user administration needs the admin role.</p>
          </div>
        </div>
        <Empty>
          Your role can read the console but cannot list users or manage API tokens. Ask an admin.
        </Empty>
      </section>
    );
  }
  return <AdminPanel user={user} />;
}

function AdminPanel({ user }: { user: User }) {
  const [users, setUsers] = useState<Doc[]>([]);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [usersLoading, setUsersLoading] = useState(true);

  const [tokenUser, setTokenUser] = useState<string>(user.user_id);
  const [tokens, setTokens] = useState<Doc[]>([]);
  const [tokensError, setTokensError] = useState<string | null>(null);
  const [tokensLoading, setTokensLoading] = useState(true);

  const [message, setMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [createdToken, setCreatedToken] = useState<{ name: string; token: string; token_id?: string } | null>(
    null,
  );
  const [busy, setBusy] = useState(false);

  const [newUsername, setNewUsername] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<Role>("viewer");

  const [tokenName, setTokenName] = useState("");
  const [tokenScopes, setTokenScopes] = useState("");
  const [tokenDays, setTokenDays] = useState("30");
  const [tokenOwner, setTokenOwner] = useState("");

  const loadUsers = useCallback(async () => {
    setUsersLoading(true);
    setUsersError(null);
    try {
      const page = await api<Paged<Doc>>("/api/v1/users");
      setUsers(Array.isArray(page.items) ? page.items : []);
    } catch (err) {
      setUsersError(errorText(err));
    } finally {
      setUsersLoading(false);
    }
  }, []);

  const loadTokens = useCallback(async (ownerId: string) => {
    setTokensLoading(true);
    setTokensError(null);
    try {
      const params = new URLSearchParams();
      if (ownerId) {
        params.set("user_id", ownerId);
      }
      const query = params.toString();
      const page = await api<Paged<Doc>>(`/api/v1/tokens${query ? `?${query}` : ""}`);
      setTokens(Array.isArray(page.items) ? page.items : []);
    } catch (err) {
      setTokensError(errorText(err));
    } finally {
      setTokensLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  useEffect(() => {
    if (user.role === "admin") {
      void loadTokens(tokenUser);
    }
  }, [loadTokens, tokenUser, user.role]);

  async function createUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    setActionError(null);
    try {
      const created = await post<Doc>("/api/v1/users", {
        username: newUsername.trim(),
        password: newPassword,
        role: newRole,
      });
      setMessage(`User ${String(created.username || newUsername.trim())} created with role ${newRole}.`);
      setNewUsername("");
      setNewPassword("");
      setNewRole("viewer");
      await loadUsers();
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function createToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    setActionError(null);
    setCreatedToken(null);
    const scopes = tokenScopes
      .split(",")
      .map((scope) => scope.trim())
      .filter(Boolean);
    const days = Number(tokenDays);
    if (!Number.isFinite(days) || days < 1 || days > 365) {
      setActionError("Token lifetime must be between 1 and 365 days.");
      setBusy(false);
      return;
    }
    const body: Record<string, unknown> = {
      name: tokenName.trim(),
      scopes,
      expires_in_days: Math.round(days),
    };
    if (tokenOwner) {
      body.user_id = tokenOwner;
    }
    try {
      const created = await post<Doc>("/api/v1/tokens", body);
      const raw = String(created.token || "");
      setCreatedToken({
        name: String(created.name || tokenName.trim()),
        token: raw,
        token_id: created.token_id ? String(created.token_id) : undefined,
      });
      setMessage(
        `API token ${String(created.name || tokenName.trim())} created. Copy it now: the server stores only a hash.`,
      );
      setTokenName("");
      setTokenScopes("");
      setTokenOwner("");
      await loadTokens(tokenUser);
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function revokeToken(tokenId: string) {
    setBusy(true);
    setMessage(null);
    setActionError(null);
    try {
      await api(`/api/v1/tokens/${encodeURIComponent(tokenId)}`, { method: "DELETE" });
      setMessage(`Token ${tokenId} revoked.`);
      await loadTokens(tokenUser);
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <div className="page-head">
        <div>
          <h1>Users and tokens</h1>
          <p className="muted">
            Multi-user access for the control plane. Roles: viewer (read), operator (runs and
            remediation), approver (findings and approvals), admin (users and tokens). Tokens can
            only reduce a role. A <span className="mono">tenant:&lt;id&gt;</span> scope selects the tenant and is
            admin-only; non-admins can only mint role-reducing tokens for their own tenant.
          </p>
        </div>
        <button
          type="button"
          className="btn"
          onClick={() => {
            void loadUsers();
            void loadTokens(tokenUser);
          }}
        >
          Refresh
        </button>
      </div>

      {message ? (
        <div className="state state-ok" role="status">
          {message}
        </div>
      ) : null}
      {actionError ? <ErrorBox message={actionError} /> : null}

      {createdToken ? (
        <div className="card card-warn">
          <h2>New API token — shown once</h2>
          <p className="muted small">
            Copy this value now. It is not stored in plaintext and cannot be shown again. Do not put
            it in chat, logs, or source control.
          </p>
          <pre className="json-block" aria-label="New API token value">
            {createdToken.token}
          </pre>
          <div className="actions-row">
            <button
              type="button"
              className="btn"
              onClick={() => {
                setCreatedToken(null);
              }}
            >
              I copied it — hide
            </button>
          </div>
        </div>
      ) : null}

      <div className="two-col">
        <div className="card">
          <h2>Users</h2>
          {usersLoading ? (
            <Loading label="Loading users…" />
          ) : usersError ? (
            <ErrorBox message={usersError} onRetry={() => void loadUsers()} />
          ) : users.length === 0 ? (
            <Empty>No users returned.</Empty>
          ) : (
            <table className="table table-compact">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Role</th>
                  <th>Created</th>
                  <th>Disabled</th>
                </tr>
              </thead>
              <tbody>
                {users.map((item) => (
                  <tr key={String(item.user_id)}>
                    <td>
                      {String(item.username || "—")}
                      <div className="muted small mono">{String(item.user_id || "")}</div>
                    </td>
                    <td>
                      <Badge tone={String(item.role || "").toLowerCase()}>{String(item.role || "—")}</Badge>
                    </td>
                    <td className="small">{formatTime(item.created_at)}</td>
                    <td className="small">{item.disabled ? "yes" : "no"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          <h3>Create user</h3>
          <form className="form-stack" onSubmit={createUser}>
            <label>
              <span>Username</span>
              <input
                value={newUsername}
                onChange={(event) => setNewUsername(event.target.value)}
                placeholder="3-64 letters, digits, dot, dash, underscore"
                minLength={3}
                maxLength={64}
                required
              />
            </label>
            <label>
              <span>Password (at least 12 characters)</span>
              <input
                type="password"
                value={newPassword}
                onChange={(event) => setNewPassword(event.target.value)}
                minLength={12}
                maxLength={1024}
                autoComplete="new-password"
                required
              />
            </label>
            <label>
              <span>Role</span>
              <select value={newRole} onChange={(event) => setNewRole(event.target.value as Role)}>
                {ROLES.map((role) => (
                  <option key={role} value={role}>
                    {role}
                  </option>
                ))}
              </select>
            </label>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              Create user
            </button>
          </form>
        </div>

        <div className="card">
          <h2>API tokens</h2>
          <div className="filter-bar">
            <label>
              <span>Tokens for user</span>
              <select value={tokenUser} onChange={(event) => setTokenUser(event.target.value)}>
                {users.map((item) => (
                  <option key={String(item.user_id)} value={String(item.user_id)}>
                    {String(item.username || item.user_id)}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {tokensLoading ? (
            <Loading label="Loading tokens…" />
          ) : tokensError ? (
            <ErrorBox message={tokensError} onRetry={() => void loadTokens(tokenUser)} />
          ) : tokens.length === 0 ? (
            <Empty>No API tokens for this user.</Empty>
          ) : (
            <table className="table table-compact">
              <thead>
                <tr>
                  <th>Token</th>
                  <th>Name</th>
                  <th>Scopes</th>
                  <th>Expires</th>
                  <th>Revoked</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {tokens.map((token) => {
                  const id = String(token.token_id || "");
                  const revoked = Boolean(token.revoked_at);
                  return (
                    <tr key={id}>
                      <td className="mono small">{shortId(id, 18)}</td>
                      <td>{String(token.name || "—")}</td>
                      <td className="small">
                        {Array.isArray(token.scopes) && token.scopes.length > 0
                          ? (token.scopes as unknown[]).map(String).join(", ")
                          : "—"}
                      </td>
                      <td className="small">{formatTime(token.expires_at)}</td>
                      <td className="small">{revoked ? formatTime(token.revoked_at) : "no"}</td>
                      <td>
                        {!revoked ? (
                          <button
                            type="button"
                            className="btn btn-small btn-danger"
                            disabled={busy}
                            onClick={() => void revokeToken(id)}
                          >
                            Revoke
                          </button>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}

          <h3>Create API token</h3>
          <form className="form-stack" onSubmit={createToken}>
            <label>
              <span>Token name</span>
              <input
                value={tokenName}
                onChange={(event) => setTokenName(event.target.value)}
                maxLength={80}
                placeholder="ci-runner"
                required
              />
            </label>
            <label>
              <span>Owner (optional; defaults to you)</span>
              <select value={tokenOwner} onChange={(event) => setTokenOwner(event.target.value)}>
                <option value="">Me ({user.username})</option>
                {users
                  .filter((item) => item.user_id !== user.user_id)
                  .map((item) => (
                    <option key={String(item.user_id)} value={String(item.user_id)}>
                      {String(item.username || item.user_id)} ({String(item.role || "")})
                    </option>
                  ))}
              </select>
            </label>
            <label>
              <span>Scopes (comma separated, optional)</span>
              <input
                value={tokenScopes}
                onChange={(event) => setTokenScopes(event.target.value)}
                placeholder="viewer, tenant:default"
              />
            </label>
            <label>
              <span>Expires in days (1–365)</span>
              <input
                type="number"
                min={1}
                max={365}
                value={tokenDays}
                onChange={(event) => setTokenDays(event.target.value)}
              />
            </label>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              Create token
            </button>
          </form>
          <p className="muted small">
            Tokens are stored as hashes. A token scope that names a role can only lower the owner's
            role; the server rejects anything wider.
          </p>
          {tokens.length > 0 ? (
            <details>
              <summary>All token fields (admin view)</summary>
              <JsonBlock value={tokens} />
            </details>
          ) : null}
        </div>
      </div>
    </section>
  );
}
