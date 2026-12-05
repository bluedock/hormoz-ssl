import { FormEvent, useState } from "react";
import { api, type SSHKey } from "../lib/api";
import { Alert, CopyButton, Empty, StatusBadge, fmtDate, useAsync } from "../components/ui";
import { t } from "../i18n";

// The external account bindings of the ACME protocol.
//
// A binding links an account of the ACME protocol to a customer of the
// authority. The customer proves the link with a signature over the
// account, made with the key that the operator gave to the customer.
//
// The secret of the key is shown once, when the key is made. After that
// only the platform holds it.
export default function EABKeys() {
  const list = useAsync(() => api.get<{ items: SSHKey[]; total: number }>("/eab/keys"), []);
  const [name, setName] = useState("");
  const [issued, setIssued] = useState<{ kid: string; secret: string; name: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const create = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setIssued(null);
    try {
      const key = await api.post<{ kid: string; secret: string; name: string }>("/eab/keys", { name });
      setIssued(key);
      setName("");
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not make the binding");
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (id: number) => {
    if (!window.confirm("Revoke this binding? The customer that holds it cannot register an account any more.")) {
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await api.del(`/eab/keys/${id}`);
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not revoke the binding");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">{t("nav.eab")}</h1>
          <div className="page-sub">{t("eab.sub")}</div>
        </div>
      </div>

      {error && <Alert kind="error">{error}</Alert>}

      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-title" style={{ marginBottom: 12 }}>
          {t("eab.create")}
        </div>
        <form onSubmit={create}>
          <div className="form-row">
            <div className="field">
              <label htmlFor="eab-name">{t("eab.name")}</label>
              <input
                id="eab-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="the name of the customer"
                required
              />
            </div>
          </div>
          <button className="btn btn-primary" disabled={busy}>
            {busy ? <span className="spinner" /> : t("eab.createCta")}
          </button>
        </form>
      </div>

      {issued && (
        <div className="card" style={{ marginBottom: 18 }}>
          <div className="card-title" style={{ marginBottom: 12 }}>
            {t("eab.issued")}
          </div>
          <Alert kind="ok">{t("eab.issuedHint")}</Alert>
          <div style={{ marginTop: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong style={{ fontSize: 13.5 }}>KID</strong>
              <CopyButton value={issued.kid} />
            </div>
            <pre className="mono code-block">{issued.kid}</pre>
          </div>
          <div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong style={{ fontSize: 13.5 }}>{t("eab.secret")}</strong>
              <CopyButton value={issued.secret} />
            </div>
            <pre className="mono code-block">{issued.secret}</pre>
          </div>
        </div>
      )}

      <div className="card">
        <div className="card-title" style={{ marginBottom: 12 }}>
          {t("eab.keys")}
        </div>
        {list.loading ? (
          <div className="empty"><span className="spinner" /></div>
        ) : list.error ? (
          <Alert kind="error">{list.error}</Alert>
        ) : list.data && list.data.items.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>{t("eab.name")}</th>
                <th>KID</th>
                <th>{t("eab.provisioner")}</th>
                <th>{t("eab.created")}</th>
                <th>{t("eab.state")}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((k) => (
                <tr key={k.id}>
                  <td>{k.name}</td>
                  <td className="mono">{k.kid}</td>
                  <td className="mono">{k.provisioner}</td>
                  <td className="mono">{fmtDate(k.created_at)}</td>
                  <td>
                    {k.revoked_at ? (
                      <StatusBadge status="revoked" />
                    ) : k.bound_at ? (
                      <StatusBadge status="bound" />
                    ) : (
                      <StatusBadge status="active" />
                    )}
                  </td>
                  <td>
                    {!k.revoked_at && !k.bound_at && (
                      <button className="btn btn-sm btn-danger" onClick={() => revoke(k.id)} disabled={busy}>
                        {t("eab.revoke")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>{t("eab.empty")}</Empty>
        )}
      </div>
    </>
  );
}
