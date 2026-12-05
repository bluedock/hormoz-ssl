import { useParams } from "react-router-dom";
import { useState } from "react";
import { api, type Certificate } from "../lib/api";
import { Alert, CopyButton, StatusBadge, fmtDate, useAsync } from "../components/ui";
import { t } from "../i18n";

export default function CertificateDetail() {
  const { id } = useParams();
  const cert = useAsync(() => api.get<Certificate>(`/certificates/${id}`), [id]);
  const chain = useAsync(() => api.get<string>(`/certificates/${id}/chain`), [id]);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"renew" | "revoke" | null>(null);

  const revoke = async () => {
    if (!window.confirm("Revoke this certificate? The clients that trust it will refuse it.")) {
      return;
    }
    setError(null);
    setMessage(null);
    setBusy("revoke");
    try {
      await api.post(`/certificates/${id}/revoke`, { reason: 1, reason_text: "revoked from the dashboard" });
      setMessage("The certificate was revoked.");
      cert.reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : "revocation failed");
    } finally {
      setBusy(null);
    }
  };

  const renew = async () => {
    setError(null);
    setMessage(null);
    setBusy("renew");
    try {
      await api.post(`/certificates/${id}/renew`);
      setMessage("The certificate was renewed.");
      cert.reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : "renewal failed");
    } finally {
      setBusy(null);
    }
  };

  if (cert.loading) return <div className="empty"><span className="spinner" /></div>;
  if (cert.error) return <Alert kind="error">{cert.error}</Alert>;
  const c = cert.data;
  if (!c) return null;

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">{c.common_name}</h1>
          <div className="page-sub">
            Certificate #{c.id} · <StatusBadge status={c.status} />
          </div>
        </div>
        <div style={{ display: "flex", gap: 10 }}>
          <button className="btn" onClick={renew} disabled={busy !== null}>
            {busy === "renew" ? <span className="spinner" /> : t("cert.renewNow")}
          </button>
          <button
            className="btn btn-danger"
            onClick={revoke}
            disabled={busy !== null || c.status === "revoked"}
          >
            {busy === "revoke" ? <span className="spinner" /> : "Revoke"}
          </button>
        </div>
      </div>

      {error && <Alert kind="error">{error}</Alert>}
      {message && <Alert kind="ok">{message}</Alert>}

      <div className="grid grid-2">
        <div className="card">
          <div className="card-title" style={{ marginBottom: 12 }}>
            {t("cert.details")}
          </div>
          <dl className="kv">
            <dt>Serial number</dt>
            <dd className="mono">{c.serial_number}</dd>
            <dt>Subject</dt>
            <dd className="mono">{c.subject}</dd>
            <dt>Issuer</dt>
            <dd className="mono">{c.issuer}</dd>
            <dt>Valid from</dt>
            <dd className="mono">{fmtDate(c.not_before)}</dd>
            <dt>Valid until</dt>
            <dd className="mono">{fmtDate(c.not_after)}</dd>
            <dt>Key algorithm</dt>
            <dd>{c.key_algorithm}</dd>
            <dt>Signature algorithm</dt>
            <dd>{c.signature_algorithm}</dd>
            <dt>Source</dt>
            <dd>{c.source}</dd>
            <dt>Auto renew</dt>
            <dd>{c.auto_renew ? "enabled" : "disabled"}</dd>
            <dt>SHA-256 fingerprint</dt>
            <dd className="mono">{c.fingerprint_sha256}</dd>
          </dl>
        </div>

        <div className="card">
          <div className="card-title" style={{ marginBottom: 12 }}>
            {t("cert.sans")}
          </div>
          <div className="pill-row">
            {c.sans.map((s) => (
              <span className="badge badge-info" key={s}>
                {s}
              </span>
            ))}
          </div>

          <div className="card-title" style={{ margin: "18px 0 10px" }}>
            {t("cert.chain")}
          </div>
          <div className="copy-box">{chain.loading ? "loading…" : chain.error ? chain.error : chain.data}</div>
          <div style={{ marginTop: 10 }}>
            <CopyButton value={chain.data ?? ""} label="Copy chain" />
          </div>
        </div>
      </div>
    </>
  );
}
