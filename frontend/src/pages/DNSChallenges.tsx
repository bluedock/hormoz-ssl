import { useState } from "react";
import { api, type DNSChallenge } from "../lib/api";
import { Alert, CopyButton, Empty, StatusBadge, useAsync } from "../components/ui";
import { t } from "../i18n";

// The challenges of the dns.
//
// A challenge of the dns proves the control of a name with a record of
// the type TXT. When the domain carries a provider of its DNS, the
// platform writes the record by itself. When it does not, the operator
// writes it by hand, and this page tells what is waiting and what to
// write.
export default function DNSChallenges() {
  const list = useAsync(() => api.get<{ items: DNSChallenge[]; total: number }>("/challenges/dns"), []);
  const [error, setError] = useState<string | null>(null);

  const retry = async (token: string) => {
    setError(null);
    try {
      await api.post("/challenges/dns/retry", { token });
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not try the validation again");
    }
  };

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">{t("nav.challenges")}</h1>
          <div className="page-sub">{t("challenges.sub")}</div>
        </div>
      </div>

      {error && <Alert kind="error">{error}</Alert>}

      <div className="card">
        {list.loading ? (
          <div className="empty"><span className="spinner" /></div>
        ) : list.error ? (
          <Alert kind="error">{list.error}</Alert>
        ) : list.data && list.data.items.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>{t("challenges.domain")}</th>
                <th>{t("challenges.record")}</th>
                <th>{t("challenges.value")}</th>
                <th>{t("challenges.status")}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((c) => (
                <tr key={c.token}>
                  <td className="mono">{c.domain || " - "}</td>
                  <td className="mono">
                    {c.record_type} {c.record_name}
                  </td>
                  <td className="mono" style={{ wordBreak: "break-all" }}>
                    {c.value}
                    <div style={{ marginTop: 6 }}>
                      <CopyButton value={c.value} />
                    </div>
                  </td>
                  <td><StatusBadge status={c.status} /></td>
                  <td>
                    <button className="btn btn-sm" onClick={() => retry(c.token)}>
                      {t("challenges.retry")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>{t("challenges.empty")}</Empty>
        )}
      </div>
    </>
  );
}
