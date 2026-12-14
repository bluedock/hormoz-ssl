import { FormEvent, useState } from "react";
import { api } from "../lib/api";
import { Alert, fmtDate, useAsync } from "../components/ui";
import { t } from "../i18n";

interface Setting {
  key: string;
  value: unknown;
  updated_at: string;
}

interface MFASetup {
  mfa_enabled: boolean;
  issuer: string;
  account: string;
  recovery_codes_left: number;
}

interface MFAEnrolment {
  secret: string;
  uri: string;
}

export default function Settings() {
  const list = useAsync(() => api.get<{ items: Setting[] }>("/settings"), []);
  const due = useAsync(() => api.get<{ items: unknown[]; count: number }>("/renewal/due"), []);
  const mfa = useAsync(() => api.get<MFASetup>("/auth/mfa"), []);
  const [key, setKey] = useState("");
  const [value, setValue] = useState('{\n  "enabled": true\n}');
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [secret, setSecret] = useState<string | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const parsed = JSON.parse(value);
      await api.put(`/settings/${encodeURIComponent(key)}`, parsed);
      setMessage(`Setting ${key} saved.`);
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not save the setting");
    } finally {
      setBusy(false);
    }
  };

  const runRenewal = async () => {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await api.post<{ checked: number; renewed: number; failed: number }>("/renewal/run");
      setMessage(`Renewal run finished: ${res.renewed} renewed, ${res.failed} failed.`);
      due.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "renewal run failed");
    } finally {
      setBusy(false);
    }
  };

  const startEnrolment = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await api.post<MFAEnrolment>("/auth/mfa/enroll", { password, code });
      setSecret(res.secret);
      setCode("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not start the enrolment");
    } finally {
      setBusy(false);
    }
  };

  const confirmEnrolment = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await api.post<{ recovery_codes?: string[] }>("/auth/mfa/confirm", { code });
      setRecoveryCodes(res.recovery_codes ?? []);
      setSecret(null);
      setCode("");
      mfa.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not confirm the enrolment");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">Settings & maintenance</h1>
          <div className="page-sub">System configuration and renewal operations</div>
        </div>
      </div>

      {error && <Alert kind="error">{error}</Alert>}
      {message && <Alert kind="ok">{message}</Alert>}

      <div className="grid grid-2">
        <div className="card">
          <div className="card-title" style={{ marginBottom: 12 }}>
            {t("settings.store")}
          </div>
          <form onSubmit={save}>
            <div className="field">
              <label htmlFor="sk">{t("settings.key")}</label>
              <input id="sk" value={key} onChange={(e) => setKey(e.target.value)} placeholder="renewal.policy" required />
            </div>
            <div className="field">
              <label htmlFor="sv">{t("settings.value")}</label>
              <textarea id="sv" rows={6} value={value} onChange={(e) => setValue(e.target.value)} />
            </div>
            <button className="btn btn-primary" disabled={busy}>
              {busy ? <span className="spinner" /> : t("settings.save")}
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-title" style={{ marginBottom: 12 }}>
            {t("settings.renewal")}
          </div>
          <p style={{ color: "var(--muted)", fontSize: 13.5, marginTop: 0 }}>
            {due.data ? `${due.data.count} certificate(s) are inside the renewal window.` : "Checking…"}
          </p>
          <button className="btn" onClick={runRenewal} disabled={busy}>
            {busy ? <span className="spinner" /> : t("settings.runRenewal")}
          </button>
        </div>
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <div className="card-title" style={{ marginBottom: 12 }}>
          Two-factor authentication
        </div>
        {mfa.loading ? (
          <div className="empty"><span className="spinner" /></div>
        ) : mfa.data && mfa.data.mfa_enabled ? (
          <p style={{ color: "var(--muted)", fontSize: 13.5, marginTop: 0 }}>
            The second factor is on. {mfa.data.recovery_codes_left} recovery code(s) are left.
          </p>
        ) : secret ? (
          <form onSubmit={confirmEnrolment}>
            <p style={{ color: "var(--muted)", fontSize: 13.5, marginTop: 0 }}>
              Add this secret to the authenticator app, then enter the code it shows:
            </p>
            <div className="field">
              <label htmlFor="ms">Secret</label>
              <input id="ms" className="mono" value={secret} readOnly />
            </div>
            <div className="field">
              <label htmlFor="mc">One-Time Code</label>
              <input
                id="mc"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/[^0-9]/g, "").slice(0, 6))}
                inputMode="numeric"
                autoComplete="one-time-code"
                required
              />
            </div>
            <button className="btn btn-primary" disabled={busy || code.length !== 6}>
              {busy ? <span className="spinner" /> : "Confirm"}
            </button>
          </form>
        ) : (
          <form onSubmit={startEnrolment}>
            <p style={{ color: "var(--muted)", fontSize: 13.5, marginTop: 0 }}>
              The password is required to turn the second factor on.
            </p>
            <div className="field">
              <label htmlFor="mp">Password</label>
              <input
                id="mp"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
              />
            </div>
            <button className="btn btn-primary" disabled={busy}>
              {busy ? <span className="spinner" /> : "Start the enrolment"}
            </button>
          </form>
        )}
        {recoveryCodes && (
          <Alert kind="ok">
            <div>Copy the recovery codes now  -  they are not shown again:</div>
            <div className="mono" style={{ marginTop: 6 }}>
              {recoveryCodes.join(" ")}
            </div>
          </Alert>
        )}
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <div className="card-title" style={{ marginBottom: 12 }}>
          Stored settings
        </div>
        {list.loading ? (
          <div className="empty"><span className="spinner" /></div>
        ) : list.data && list.data.items.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>{t("settings.key")}</th>
                <th>Value</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((s) => (
                <tr key={s.key}>
                  <td className="mono">{s.key}</td>
                  <td className="mono">{JSON.stringify(s.value)}</td>
                  <td className="mono">{fmtDate(s.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="empty">No settings have been stored.</div>
        )}
      </div>
    </>
  );
}
