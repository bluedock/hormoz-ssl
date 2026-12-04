const BASE = (import.meta.env.VITE_API_BASE as string) || "/api/v1";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

// The session lives in an HttpOnly, Secure, SameSite=Strict cookie set by
// the server. JavaScript never holds the token, so XSS cannot exfiltrate it.
// A custom header accompanies state-changing requests as CSRF protection.
export function setToken(t: string | null) {
  // Kept for source compatibility; the token itself is in an HttpOnly cookie.
  // Only a local "logged in" marker is kept in sessionStorage.
  if (t) sessionStorage.setItem("hormoz.session", "1");
  else sessionStorage.removeItem("hormoz.session");
}

export function getToken() {
  // The browser sends the cookie automatically. This only reports whether
  // the app has completed a login in this page session.
  return sessionStorage.getItem("hormoz.session") === "1";
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("X-Requested-With", "XMLHttpRequest");
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    headers,
    credentials: "include",
  });
  if (res.status === 401) {
    sessionStorage.removeItem("hormoz.session");
    throw new ApiError(401, "session expired, please sign in again");
  }
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    const msg =
      data && typeof data === "object" && "error" in data
        ? String((data as { error: { message?: string } }).error?.message ?? res.statusText)
        : res.statusText;
    throw new ApiError(res.status, msg);
  }
  return data as T;
}

export const api = {
  get: <T>(p: string) => request<T>(p),
  post: <T>(p: string, body?: unknown) =>
    request<T>(p, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) }),
  put: <T>(p: string, body?: unknown) =>
    request<T>(p, { method: "PUT", body: body === undefined ? undefined : JSON.stringify(body) }),
  patch: <T>(p: string, body?: unknown) =>
    request<T>(p, { method: "PATCH", body: body === undefined ? undefined : JSON.stringify(body) }),
  del: <T>(p: string) => request<T>(p, { method: "DELETE" }),
};

export interface User {
  id: number;
  username: string;
  email: string;
  role: string;
  permissions: string[];
  status: string;
  last_login_at?: string | null;
}

export interface Stats {
  total_certificates: number;
  active_certificates: number;
  expiring_soon: number;
  expired_certificates: number;
  revoked_certificates: number;
  total_domains: number;
  active_domains: number;
  acme_accounts: number;
  users: number;
  revocations_30d: number;
}

export interface Certificate {
  id: number;
  serial_number: string;
  common_name: string;
  sans: string[];
  issuer: string;
  subject: string;
  not_before: string;
  not_after: string;
  key_algorithm: string;
  signature_algorithm: string;
  fingerprint_sha256: string;
  source: string;
  status: string;
  auto_renew: boolean;
  expires_in_days: number;
  created_at: string;
}

export interface Domain {
  id: number;
  name: string;
  status: string;
  verification: string;
  dns_provider?: string;
  auto_renew: boolean;
  renew_before_days: number;
  notes?: string;
  certificate_count: number;
  created_at: string;
}

export interface ACMEAccount {
  id: number;
  email: string;
  account_url: string;
  status: string;
  created_at: string;
  last_used_at?: string | null;
}

export interface AuditEvent {
  id: number;
  actor_label: string;
  action: string;
  resource: string;
  resource_id: string;
  status: string;
  ip_address: string;
  created_at: string;
}

export interface Overview {
  stats: Stats;
  ca_health: { healthy?: boolean; directory?: string; error?: string };
  generated_at: string;
}

export interface SSHKey {
  id: number;
  kid: string;
  name: string;
  provisioner: string;
  created_at: string;
  revoked_at?: string | null;
  bound_at?: string | null;
}

export interface SSHCertificateAnswer {
  certificate: string;
  private_key: string;
  ca_certificate: string;
  principal: string;
  valid_after: string;
  valid_before: string;
  comment?: string;
}

export interface TransparencyEntry {
  id: number;
  serial: string;
  subject: string;
  issuer: string;
  not_before: string;
  not_after: string;
  leaf_hash: string;
  previous_hash: string;
  entry_hash: string;
  timestamp: string;
}

export interface TransparencyLog {
  entries: TransparencyEntry[];
  size: number;
  head: string;
  algorithm: string;
  chain: string;
  generated_at: string;
}

export interface DNSChallenge {
  token: string;
  status: string;
  value: string;
  record_name: string;
  record_type: string;
  domain?: string;
}

export interface CertificateProfile {
  name: string;
  description: string;
  key_usage: string[];
  extended_key_usage: string[];
}
