import { FormEvent, useState } from "react";
import { api, type ACMEAccount } from "../lib/api";
import { Alert, Empty, StatusBadge, fmtDate, useAsync } from "../components/ui";
import { t } from "../i18n";

export default function ACMEAccounts() {
  const list = useAsync(() => api.get<{ items: ACMEAccount[] }>("/acme/accounts"), []);
  const [email, setEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const create = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      await api.post("/acme/accounts", { email });
      setMessage(`ACME account registered for ${email}.`);
      setEmail("");
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "registration failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">{t("nav.acme")}</h1>
          <div className="page-sub">RFC 8555 accounts held by this authority</div>
        </div>
      </div>

      {error && <Alert kind="error">{error}</Alert>}
      {message && <Alert kind="ok">{message}</Alert>}

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-title" style={{ marginBottom: 12 }}>
          {t("acme.register")}
        </div>
        <form onSubmit={create}>
          <div className="field">
            <label htmlFor="em">{t("acme.email")}</label>
            <input id="em" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="ops@example.com" required />
          </div>
          <button className="btn btn-primary" disabled={busy}>
            {busy ? <span className="spinner" /> : t("acme.registerCta")}
          </button>
        </form>
      </div>

      <div className="card">
        {list.loading ? (
          <div className="empty"><span className="spinner" /></div>
        ) : list.data && list.data.items.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Email</th>
                <th>Status</th>
                <th>Account URL</th>
                <th>Created</th>
                <th>Last used</th>
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((a) => (
                <tr key={a.id}>
                  <td>{a.email}</td>
                  <td><StatusBadge status={a.status} /></td>
                  <td className="mono">{a.account_url}</td>
                  <td className="mono">{fmtDate(a.created_at)}</td>
                  <td className="mono">{fmtDate(a.last_used_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No ACME accounts have been registered.</Empty>
        )}
      </div>
    </>
  );
}
