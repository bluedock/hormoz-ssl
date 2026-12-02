import { api } from "../lib/api";
import { Alert, CopyButton, useAsync } from "../components/ui";

export default function ACMEDirectory() {
  const dir = useAsync(() => api.get<Record<string, unknown>>("/acme/directory"), []);

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">ACME directory</h1>
          <div className="page-sub">
            The RFC 8555 directory served by the backing certificate authority
          </div>
        </div>
      </div>

      {dir.error && <Alert kind="error">{dir.error}</Alert>}

      <div className="card">
        {dir.loading ? (
          <div className="empty"><span className="spinner" /></div>
        ) : (
          <>
            <dl className="kv">
              {Object.entries(dir.data ?? {}).map(([k, v]) => (
                <div key={k} style={{ display: "contents" }}>
                  <dt>{k}</dt>
                  <dd className="mono">{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd>
                </div>
              ))}
            </dl>
            <div style={{ marginTop: 14 }}>
              <CopyButton value={JSON.stringify(dir.data ?? {}, null, 2)} label="Copy directory JSON" />
            </div>
          </>
        )}
      </div>

      <div className="card" style={{ marginTop: 18 }}>
        <div className="card-title" style={{ marginBottom: 10 }}>
          Using the directory
        </div>
        <div className="copy-box">{`# Certbot
certbot certonly --server ${(dir.data?.directory as string) ?? "https://ca.hormoz-ssl.local/acme/acme/directory"} \\
  --dns-cloudflare --dns-cloudflare-credentials /etc/letsencrypt/cloudflare.ini \\
  -d app.example.com

# Caddy
ca https://ca.hormoz-ssl.local/acme/acme/directory {
  trusted_roots /etc/ssl/certs/hormoz-root-ca.crt
}`}</div>
      </div>
    </>
  );
}
