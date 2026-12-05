import { FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import { api, type Certificate } from "../lib/api";
import { Alert, Empty, StatusBadge, fmtDate, useAsync } from "../components/ui";
import { t } from "../i18n";

export default function Certificates() {
  const [status, setStatus] = useState("");
  const [q, setQ] = useState("");
  const [domains, setDomains] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const list = useAsync(
    () =>
      api.get<{ items: Certificate[]; total: number }>(
        `/certificates?limit=100&status=${encodeURIComponent(status)}&q=${encodeURIComponent(q)}`
      ),
    [status, q]
  );

  const issue = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const names = domains
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.post<{ certificate: Certificate }>("/certificates", {
        domains: names,
      });
      setMessage(`Certificate issued for ${res.certificate.common_name}.`);
      setDomains("");
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "issuance failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">{t("nav.certificates")}</h1>
          <div className="page-sub">
            {list.data ? `${list.data.total} certificate(s) match the current filter` : "Issued certificates"}
          </div>
        </div>
      </div>

      {error && <Alert kind="error">{error}</Alert>}
      {message && <Alert kind="ok">{message}</Alert>}

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-title" style={{ marginBottom: 12 }}>
          {t("cert.issue")}
        </div>
        <form onSubmit={issue}>
          <div className="field">
            <label htmlFor="d">{t("cert.domains")}</label>
            <input
              id="d"
              value={domains}
              onChange={(e) => setDomains(e.target.value)}
              placeholder="app.example.com, www.example.com"
              required
            />
          </div>
          <button className="btn btn-primary" disabled={busy}>
            {busy ? <span className="spinner" /> : t("cert.issueCta")}
          </button>
        </form>
      </div>

      <div className="card">
        <div className="toolbar">
          <input
            aria-label="Search certificates"
            placeholder="Search name or SAN"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All statuses</option>
            <option value="active">Active</option>
            <option value="expired">Expired</option>
            <option value="revoked">Revoked</option>
          </select>
        </div>

        {list.loading ? (
          <div className="empty">
            <span className="spinner" />
          </div>
        ) : list.error ? (
          <Alert kind="error">{list.error}</Alert>
        ) : list.data && list.data.items.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Common name</th>
                <th>SANs</th>
                <th>{t("cert.status")}</th>
                <th>Issued</th>
                <th>{t("cert.expires")}</th>
                <th>{t("cert.days")}</th>
                <th>Renew</th>
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((c) => (
                <tr key={c.id}>
                  <td>
                    <Link to={`/certificates/${c.id}`}>{c.common_name}</Link>
                  </td>
                  <td className="mono">
                    <div className="pill-row">
                      {c.sans.slice(0, 4).map((s) => (
                        <span className="badge badge-muted" key={s}>
                          {s}
                        </span>
                      ))}
                      {c.sans.length > 4 && <span className="badge badge-muted">+{c.sans.length - 4}</span>}
                    </div>
                  </td>
                  <td>
                    <StatusBadge status={c.status} />
                  </td>
                  <td className="mono">{fmtDate(c.not_before)}</td>
                  <td className="mono">{fmtDate(c.not_after)}</td>
                  <td>{c.expires_in_days}</td>
                  <td>{c.auto_renew ? "auto" : "manual"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No certificates match this filter.</Empty>
        )}
      </div>
    </>
  );
}
