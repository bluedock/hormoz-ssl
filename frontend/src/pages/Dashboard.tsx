import { Link } from "react-router-dom";
import { api, type Certificate, type Overview } from "../lib/api";
import { Alert, Card, StatusBadge, fmtDate, useAsync } from "../components/ui";
import { t } from "../i18n";

export default function Dashboard() {
  const overview = useAsync(() => api.get<Overview>("/overview"), []);
  const certs = useAsync(
    () => api.get<{ items: Certificate[] }>("/certificates?limit=8"),
    []
  );

  const s = overview.data?.stats;
  const ca = overview.data?.ca_health;

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">{t("nav.dashboard")}</h1>
          <div className="page-sub">
            Certificate authority status and issuance overview
            {overview.data ? ` · updated ${fmtDate(overview.data.generated_at)}` : ""}
          </div>
        </div>
        <Link className="btn btn-primary" to="/certificates">
          {t("overview.issue")}
        </Link>
      </div>

      {overview.error && <div className="alert alert-error">{overview.error}</div>}

      <div className="grid grid-4" style={{ marginBottom: 18 }}>
        <Card title={t("overview.active")} value={s?.active_certificates ?? " - "} tone="ok" hint="currently valid" />
        <Card title={t("overview.expiring")} value={s?.expiring_soon ?? " - "} tone="warn" hint="within 30 days" />
        <Card title={t("overview.revoked")} value={s?.revoked_certificates ?? " - "} tone="danger" hint="all time" />
        <Card title={t("overview.domains")} value={s?.total_domains ?? " - "} tone="accent" hint={`${s?.active_domains ?? 0} active`} />
      </div>

      <div className="grid grid-2">
        <div className="card">
          <div className="card-title">CA health</div>
          {ca?.healthy ? (
            <div style={{ marginTop: 12 }}>
              <StatusBadge status="active" />
              <div style={{ marginTop: 10 }} className="mono">
                {ca.directory}
              </div>
            </div>
          ) : (
            <div style={{ marginTop: 12 }}>
              <StatusBadge status="invalid" />
              <div style={{ marginTop: 10, color: "var(--muted)" }}>
                {ca?.error ?? "the ACME directory is not reachable"}
              </div>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title">Totals</div>
          <dl className="kv" style={{ marginTop: 12 }}>
            <dt>Certificates issued</dt>
            <dd>{s?.total_certificates ?? " - "}</dd>
            <dt>Expired</dt>
            <dd>{s?.expired_certificates ?? " - "}</dd>
            <dt>ACME accounts</dt>
            <dd>{s?.acme_accounts ?? " - "}</dd>
            <dt>Users</dt>
            <dd>{s?.users ?? " - "}</dd>
            <dt>Revocations (30 days)</dt>
            <dd>{s?.revocations_30d ?? " - "}</dd>
          </dl>
        </div>
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <div className="card-title" style={{ marginBottom: 12 }}>
          {t("overview.recent")}
        </div>
        {certs.loading ? (
          <div className="empty">
            <span className="spinner" />
          </div>
        ) : certs.error ? (
          <Alert kind="error">{certs.error}</Alert>
        ) : certs.data && certs.data.items.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Common name</th>
                <th>Status</th>
                <th>Expires</th>
                <th>Days left</th>
              </tr>
            </thead>
            <tbody>
              {certs.data.items.map((c) => (
                <tr key={c.id}>
                  <td>
                    <Link to={`/certificates/${c.id}`}>{c.common_name}</Link>
                  </td>
                  <td>
                    <StatusBadge status={c.status} />
                  </td>
                  <td className="mono">{fmtDate(c.not_after)}</td>
                  <td>{c.expires_in_days}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="empty">{t("overview.noCerts")}</div>
        )}
      </div>
    </>
  );
}
