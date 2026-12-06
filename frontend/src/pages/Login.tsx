import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { Alert } from "../components/ui";

type LoginResponse = {
  mfa_required?: boolean;
  challenge?: string;
};

export default function Login() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [challenge, setChallenge] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const navigate = useNavigate();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (challenge) {
        // The server puts the session in the HttpOnly cookie, so a
        // successful answer carries no token for the browser to read.
        // A recovery code replaces the code of the authenticator app.
        const path = useRecovery ? "/auth/mfa/recovery" : "/auth/mfa/verify";
        await api.post<LoginResponse>(path, { challenge, code });
        navigate("/", { replace: true });
        return;
      }

      const res = await api.post<LoginResponse>("/auth/login", { username, password });
      if (res.mfa_required && res.challenge) {
        setChallenge(res.challenge);
        setCode("");
        return;
      }
      navigate("/", { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setBusy(false);
    }
  };

  const back = () => {
    setChallenge(null);
    setCode("");
    setUseRecovery(false);
    setError(null);
  };

  return (
    <div className="login-wrap">
      <div className="card login-card">
        <div className="login-brand">
          <div className="brand-mark">H</div>
          <div>
            <div className="brand-name">Hormoz SSL</div>
            <div className="brand-sub">Certificate Authority</div>
          </div>
        </div>

        {error && <Alert kind="error">{error}</Alert>}

        <form onSubmit={submit} className="login-form">
          {challenge ? (
            <>
              <div className="field">
                <label htmlFor="c">{useRecovery ? "Recovery Code" : "One-Time Code"}</label>
                <input
                  id="c"
                  className="mfa-field"
                  value={code}
                  onChange={(e) =>
                    setCode(
                      useRecovery
                        ? e.target.value.replace(/[^0-9a-f]/gi, "").slice(0, 10)
                        : e.target.value.replace(/[^0-9]/g, "").slice(0, 6)
                    )
                  }
                  inputMode={useRecovery ? "text" : "numeric"}
                  autoComplete={useRecovery ? "one-time-code" : "one-time-code"}
                  autoFocus
                  placeholder={useRecovery ? "0a1b2c3d4e" : "000000"}
                  required
                />
              </div>
              <div className="login-actions">
                <button className="btn btn-primary" disabled={busy || (useRecovery ? code.length < 10 : code.length !== 6)}>
                  {busy ? <span className="spinner" /> : "Verify"}
                </button>
                <button type="button" className="btn btn-danger" onClick={back} disabled={busy}>
                  Back
                </button>
              </div>
              <div className="login-actions">
                <button
                  type="button"
                  className="btn btn-link"
                  onClick={() => {
                    setUseRecovery(!useRecovery);
                    setCode("");
                    setError(null);
                  }}
                  disabled={busy}
                >
                  {useRecovery ? "Use the code of the authenticator app" : "Use a recovery code"}
                </button>
              </div>
            </>
          ) : (
            <>
              <div className="field">
                <label htmlFor="u">Username</label>
                <input id="u" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
              </div>
              <div className="field">
                <label htmlFor="p">Password</label>
                <input id="p" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
              </div>
              <button className="btn btn-primary" disabled={busy}>
                {busy ? <span className="spinner" /> : "Sign In"}
              </button>
            </>
          )}
        </form>

        <div className="login-notice">
          Hormoz SSL is a private certificate authority. Certificates issued here are trusted only by
          systems that install the Hormoz SSL Root CA. This is not a publicly trusted CA.
        </div>
      </div>
    </div>
  );
}