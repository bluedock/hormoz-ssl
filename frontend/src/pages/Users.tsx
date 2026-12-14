import { FormEvent, useState } from "react";
import { api } from "../lib/api";
import { Alert, Empty, StatusBadge, fmtDate, useAsync } from "../components/ui";
import { t } from "../i18n";

interface UserRow {
  id: number;
  username: string;
  email: string;
  role: string;
  status: string;
  mfa_enabled: boolean;
  failed_logins: number;
  locked_until?: string | null;
  last_login_at?: string | null;
  created_at: string;
}

interface ApiKeyRow {
  id: number;
  name: string;
  prefix: string;
  scopes: string[];
  last_used_at?: string | null;
  expires_at?: string | null;
  revoked_at?: string | null;
  created_at: string;
}

export default function Users() {
  const users = useAsync(() => api.get<{ items: UserRow[] }>("/users"), []);
  const keys = useAsync(() => api.get<{ items: ApiKeyRow[] }>("/api-keys"), []);
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("viewer");
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [issuedKey, setIssuedKey] = useState<string | null>(null);
  const [keyName, setKeyName] = useState("");
  const [busy, setBusy] = useState(false);

  const createUser = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      await api.post("/users", { username, email, password, role });
      setMessage(`User ${username} created.`);
      setUsername("");
      setEmail("");
      setPassword("");
      users.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not create the user");
    } finally {
      setBusy(false);
    }
  };

  const createKey = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ key: string }>("/api-keys", { name: keyName });
      setIssuedKey(res.key);
      setKeyName("");
      keys.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not create the API key");
    } finally {
      setBusy(false);
    }
  };

  const revokeKey = async (id: number) => {
    if (!window.confirm("Revoke this API key? The programs that use it stop working at once.")) {
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await api.del(`/api-keys/${id}`);
      keys.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not revoke the key");
    } finally {
      setBusy(false);
    }
  };

  const resetMFA = async (id: number, username: string) => {
    if (
      !window.confirm(
        `Turn the second factor of ${username} off? The sessions of the user are revoked and the recovery codes are deleted.`
      )
    ) {
      return;
    }
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      await api.post(`/users/${id}/mfa/reset`, {});
      setMessage(`The second factor of ${username} was turned off.`);
      users.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not reset the second factor");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">Users & access</h1>
          <div className="page-sub">{t("users.role")}-based access control and API credentials</div>
        </div>
      </div>

      {error && <Alert kind="error">{error}</Alert>}
      {message && <Alert kind="ok">{message}</Alert>}
      {issuedKey && (
        <Alert kind="ok">
          <div>Copy this API key now  -  it is not shown again:</div>
          <div className="mono" style={{ marginTop: 6 }}>{issuedKey}</div>
        </Alert>
      )}

      <div className="grid grid-2">
        <div className="card">
          <div className="card-title" style={{ marginBottom: 12 }}>
            {t("users.create")}
          </div>
          <form onSubmit={createUser}>
            <div className="form-row">
              <div className="field">
                <label htmlFor="un">{t("users.username")}</label>
                <input id="un" value={username} onChange={(e) => setUsername(e.target.value)} required />
              </div>
              <div className="field">
                <label htmlFor="ue">{t("users.email")}</label>
                <input id="ue" type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
              </div>
            </div>
            <div className="form-row">
              <div className="field">
                <label htmlFor="up">{t("users.password")}</label>
                <input id="up" type="password" value={password} onChange={(e) => setPassword(e.target.value)} minLength={12} required />
              </div>
              <div className="field">
                <label htmlFor="ur">{t("users.role")}</label>
                <select id="ur" value={role} onChange={(e) => setRole(e.target.value)}>
                  <option value="admin">admin</option>
                  <option value="operator">operator</option>
                  <option value="auditor">auditor</option>
                  <option value="viewer">viewer</option>
                </select>
              </div>
            </div>
            <button className="btn btn-primary" disabled={busy}>
              {busy ? <span className="spinner" /> : t("users.createCta")}
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-title" style={{ marginBottom: 12 }}>
            Issue an API key
          </div>
          <form onSubmit={createKey}>
            <div className="field">
              <label htmlFor="kn">{t("users.keyName")}</label>
              <input id="kn" value={keyName} onChange={(e) => setKeyName(e.target.value)} placeholder="ci-pipeline" required />
            </div>
            <button className="btn btn-primary" disabled={busy}>
              {busy ? <span className="spinner" /> : t("users.createKey")}
            </button>
          </form>
        </div>
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <div className="card-title" style={{ marginBottom: 12 }}>
          Users
        </div>
        {users.loading ? (
          <div className="empty"><span className="spinner" /></div>
        ) : users.data && users.data.items.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>{t("users.username")}</th>
                <th>{t("users.email")}</th>
                <th>{t("users.role")}</th>
                <th>Status</th>
                <th>Failed logins</th>
                <th>Last login</th>
                <th>Created</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {users.data.items.map((u) => (
                <tr key={u.id}>
                  <td>{u.username}</td>
                  <td>{u.email}</td>
                  <td><span className="badge badge-info">{u.role}</span></td>
                  <td><StatusBadge status={u.status} /></td>
                  <td>{u.failed_logins}</td>
                  <td className="mono">{fmtDate(u.last_login_at)}</td>
                  <td className="mono">{fmtDate(u.created_at)}</td>
                  <td>
                    {u.mfa_enabled && (
                      <button className="btn btn-sm btn-danger" onClick={() => resetMFA(u.id, u.username)} disabled={busy}>
                        Reset MFA
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No users found.</Empty>
        )}
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <div className="card-title" style={{ marginBottom: 12 }}>
          {t("users.keys")}
        </div>
        {keys.loading ? (
          <div className="empty"><span className="spinner" /></div>
        ) : keys.data && keys.data.items.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Prefix</th>
                <th>Scopes</th>
                <th>Last used</th>
                <th>Status</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {keys.data.items.map((k) => (
                <tr key={k.id}>
                  <td>{k.name}</td>
                  <td className="mono">{k.prefix}…</td>
                  <td className="mono">{(k.scopes ?? []).join(", ")}</td>
                  <td className="mono">{fmtDate(k.last_used_at)}</td>
                  <td><StatusBadge status={k.revoked_at ? "revoked" : "active"} /></td>
                  <td>
                    {!k.revoked_at && (
                      <button className="btn btn-sm btn-danger" onClick={() => revokeKey(k.id)} disabled={busy}>
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No {t("users.keys")} have been issued.</Empty>
        )}
      </div>
    </>
  );
}
