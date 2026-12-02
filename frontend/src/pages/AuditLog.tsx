import { api, type AuditEvent } from "../lib/api";
import { Alert, Empty, StatusBadge, fmtDate, useAsync } from "../components/ui";
import { t } from "../i18n";

export default function AuditLog() {
  const list = useAsync(() => api.get<{ items: AuditEvent[] }>("/audit?limit=200"), []);

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">{t("audit.title")}</h1>
          <div className="page-sub">Immutable record of every privileged action</div>
        </div>
      </div>

      <div className="card">
        {list.loading ? (
          <div className="empty"><span className="spinner" /></div>
        ) : list.error ? (
          <Alert kind="error">{list.error}</Alert>
        ) : list.data && list.data.items.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>{t("audit.time")}</th>
                <th>{t("audit.actor")}</th>
                <th>{t("audit.action")}</th>
                <th>{t("audit.resource")}</th>
                <th>Status</th>
                <th>IP</th>
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((e) => (
                <tr key={e.id}>
                  <td className="mono">{fmtDate(e.created_at)}</td>
                  <td>{e.actor_label}</td>
                  <td className="mono">{e.action}</td>
                  <td className="mono">
                    {e.resource}
                    {e.resource_id ? ` #${e.resource_id}` : ""}
                  </td>
                  <td><StatusBadge status={e.status} /></td>
                  <td className="mono">{e.ip_address}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>No audit events have been recorded yet.</Empty>
        )}
      </div>
    </>
  );
}
