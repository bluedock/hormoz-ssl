import { FormEvent, useState } from "react";
import { api, type Domain } from "../lib/api";
import { Alert, Empty, StatusBadge, fmtDate, useAsync } from "../components/ui";
import { t } from "../i18n";

export default function Domains() {
  const list = useAsync(() => api.get<{ items: Domain[] }>("/domains"), []);
  const [name, setName] = useState("");
  const [verification, setVerification] = useState("http01");
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const create = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      await api.post("/domains", { name, verification, auto_renew: true, renew_before_days: 30 });
      setMessage(`Domain ${name} was registered.`);
      setName("");
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not register the domain");
    } finally {
      setBusy(false);
    }
  };

  const remove = async (id: number) => {
    if (!window.confirm("Delete this domain? The certificates issued for it stay, but the domain is no longer renewed.")) {
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await api.del(`/domains/${id}`);
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not delete the domain");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">{t("nav.domains")}</h1>
          <div className="page-sub">Names this authority is allowed to certify</div>
        </div>
      </div>

      {error && <Alert kind="error">{error}</Alert>}
      {message && <Alert kind="ok">{message}</Alert>}

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-title" style={{ marginBottom: 12 }}>
          {t("domain.add")}
        </div>
        <form onSubmit={create}>
          <div className="form-row">
            <div className="field">
              <label htmlFor="dn">{t("domain.name")}</label>
              <input id="dn" value={name} onChange={(e) => setName(e.target.value)} placeholder="app.example.com" required />
            </div>
            <div className="field">
              <label htmlFor="vf">{t("domain.validation")}</label>
              <select id="vf" value={verification} onChange={(e) => setVerification(e.target.value)}>
                <option value="http01">HTTP-01</option>
                <option value="dns01">DNS-01</option>
                <option value="tls-alpn01">TLS-ALPN-01</option>
                <option value="manual">Manual</option>
              </select>
            </div>
          </div>
          <button className="btn btn-primary" disabled={busy}>
            {busy ? <span className="spinner" /> : t("domain.register")}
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
                <th>Domain</th>
                <th>Status</th>
                <th>Validation</th>
                <th>Certificates</th>
                <th>Auto renew</th>
                <th>Added</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((d) => (
                <tr key={d.id}>
                  <td>{d.name}</td>
                  <td><StatusBadge status={d.status} /></td>
                  <td>{d.verification}</td>
                  <td>{d.certificate_count}</td>
                  <td>{d.auto_renew ? "yes" : "no"}</td>
                  <td className="mono">{fmtDate(d.created_at)}</td>
                  <td>
                    <button className="btn btn-sm btn-danger" onClick={() => remove(d.id)} disabled={busy}>
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No domains are registered yet.</Empty>
        )}
      </div>
    </>
  );
}
