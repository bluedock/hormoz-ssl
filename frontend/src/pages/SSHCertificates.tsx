import { FormEvent, useState } from "react";
import { api, type SSHCertificateAnswer } from "../lib/api";
import { Alert, CopyButton, Empty, fmtDate, useAsync } from "../components/ui";
import { t } from "../i18n";

// The certificates of the ssh.
//
// A certificate of the ssh says who a person is and which machines they
// may enter, without a password and without a key that sits on the
// machine of the person. The authority signs it with the same authority
// that signs the certificates of the tls.
export default function SSHCertificates() {
  const caKey = useAsync(() => api.get<{ certificate: string }>("/ssh/ca-key"), []);
  const [principal, setPrincipal] = useState("");
  const [validHours, setValidHours] = useState(8);
  const [comment, setComment] = useState("");
  const [issued, setIssued] = useState<SSHCertificateAnswer | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const issue = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setIssued(null);
    try {
      const answer = await api.post<SSHCertificateAnswer>("/ssh/certificates", {
        principal,
        valid_hours: validHours,
        comment,
      });
      setIssued(answer);
      setPrincipal("");
      setComment("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not issue the certificate");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">{t("nav.ssh")}</h1>
          <div className="page-sub">
            Certificates that let a person into a machine without a password
          </div>
        </div>
      </div>

      {error && <Alert kind="error">{error}</Alert>}

      <div className="grid grid-2">
        <div className="card">
          <div className="card-title" style={{ marginBottom: 12 }}>
            {t("ssh.issue")}
          </div>
          <form onSubmit={issue}>
            <div className="field">
              <label htmlFor="principal">{t("ssh.principal")}</label>
              <input
                id="principal"
                value={principal}
                onChange={(e) => setPrincipal(e.target.value)}
                placeholder="deploy@example.com"
                required
              />
            </div>
            <div className="form-row">
              <div className="field">
                <label htmlFor="hours">{t("ssh.hours")}</label>
                <input
                  id="hours"
                  type="number"
                  min={1}
                  max={24}
                  value={validHours}
                  onChange={(e) => setValidHours(Number(e.target.value))}
                />
              </div>
              <div className="field">
                <label htmlFor="comment">{t("ssh.comment")}</label>
                <input
                  id="comment"
                  value={comment}
                  onChange={(e) => setComment(e.target.value)}
                  placeholder="the server of the team"
                />
              </div>
            </div>
            <button className="btn btn-primary" disabled={busy}>
              {busy ? <span className="spinner" /> : t("ssh.issueCta")}
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-title" style={{ marginBottom: 12 }}>
            {t("ssh.caKey")}
          </div>
          <p style={{ color: "var(--muted)", fontSize: 13.5, marginTop: 0 }}>
            {t("ssh.caKeyHint")}
          </p>
          {caKey.loading ? (
            <div className="empty"><span className="spinner" /></div>
          ) : caKey.error ? (
            <Alert kind="error">{caKey.error}</Alert>
          ) : (
            <div className="mono" style={{ wordBreak: "break-all" }}>
              {caKey.data?.certificate}
            </div>
          )}
        </div>
      </div>

      {issued && (
        <div className="card" style={{ marginTop: 18 }}>
          <div className="card-title" style={{ marginBottom: 12 }}>
            {t("ssh.result")}
          </div>
          <Alert kind="ok">
            {issued.principal} · {fmtDate(issued.valid_after)} → {fmtDate(issued.valid_before)}
          </Alert>

          <div style={{ marginTop: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong style={{ fontSize: 13.5 }}>{t("ssh.certificate")}</strong>
              <CopyButton value={issued.certificate} />
            </div>
            <pre className="mono code-block">{issued.certificate}</pre>
          </div>

          <div style={{ marginTop: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong style={{ fontSize: 13.5 }}>{t("ssh.privateKey")}</strong>
              <CopyButton value={issued.private_key} />
            </div>
            <pre className="mono code-block">{issued.private_key}</pre>
          </div>

          <div style={{ marginTop: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong style={{ fontSize: 13.5 }}>{t("ssh.caCertificate")}</strong>
              <CopyButton value={issued.ca_certificate} />
            </div>
            <pre className="mono code-block">{issued.ca_certificate}</pre>
          </div>
        </div>
      )}

      {!issued && !error && (
        <div className="card" style={{ marginTop: 18 }}>
          <Empty>{t("ssh.empty")}</Empty>
        </div>
      )}
    </>
  );
}
