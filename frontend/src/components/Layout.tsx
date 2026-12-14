import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useEffect, useState } from "react";
import { api, SESSION_EXPIRED, type User } from "../lib/api";
import { useLocale } from "../i18n";
import LanguageSwitcher from "./LanguageSwitcher";

type NavItem = {
  section?: string;
  to?: string;
  label?: string;
  icon?: string;
  end?: boolean;
  perm?: string;
};

// The backend enforces permissions; the dashboard mirrors the same
// boundaries so unauthorized controls are not shown at all.
const NAV: NavItem[] = [
  { section: "Overview" },
  { to: "/", label: "Dashboard", icon: "◈", end: true, perm: "certificates.read" },
  { to: "/certificates", label: "Certificates", icon: "▤", perm: "certificates.read" },
  { to: "/domains", label: "Domains", icon: "◉", perm: "domains.read" },
  { section: "ACME" },
  { to: "/acme", label: "ACME Accounts", icon: "⚿", perm: "acme.read" },
  { to: "/acme/directory", label: "Directory", icon: "⌘", perm: "acme.read" },
  { section: "Trust" },
  { to: "/ssh", label: "SSH Certificates", icon: "⇄", perm: "certificates.read" },
  { to: "/eab", label: "ACME Bindings", icon: "⊛", perm: "acme.read" },
  { section: "Administration" },
  { to: "/audit", label: "Audit Log", icon: "≡", perm: "audit.read" },
  { to: "/users", label: "Users", icon: "☺", perm: "users.read" },
  { to: "/settings", label: "Settings", icon: "⚙", perm: "certificates.read" },
];

function allowed(item: NavItem, user: User | null) {
  if (!item.perm || !user) return true;
  return user.permissions.includes("*") || user.permissions.includes(item.perm);
}

export default function Layout() {
  const [user, setUser] = useState<User | null>(null);
  const navigate = useNavigate();
  // The locale is a React value, so a language change renders the shell and
  // the pages again.
  useLocale();

  useEffect(() => {
    let active = true;
    // The cookie is sent automatically; validated by the server on every
    // request. Do not render privileged content until /auth/me resolves.
    api
      .get<User>("/auth/me")
      .then((u) => {
        if (active) setUser(u);
      })
      .catch(() => {
        if (active) {
          navigate("/login", { replace: true });
        }
      });
    return () => {
      active = false;
    };
  }, [navigate]);

  // A request that comes back with 401 means the session is gone. The
  // privileged view is dropped and the operator goes back to the sign-in
  // page instead of looking at a stale screen.
  useEffect(() => {
    const expired = () => {
      setUser(null);
      navigate("/login", { replace: true });
    };
    window.addEventListener(SESSION_EXPIRED, expired);
    return () => window.removeEventListener(SESSION_EXPIRED, expired);
  }, [navigate]);

  const logout = async () => {
    try {
      await api.post("/auth/logout");
    } catch {
      /* session dropped locally regardless */
    }
    setUser(null);
    navigate("/login");
  };

  return (
    <div className="layout">
      <aside className="sidebar" role="navigation" aria-label="Main navigation">
        <div className="brand">
          <div className="brand-mark">H</div>
          <div>
            <div className="brand-name">Hormoz SSL</div>
            <div className="brand-sub">Certificate Authority</div>
          </div>
        </div>

        {NAV.map((item, i) =>
          item.section ? (
            <div className="nav-section" key={`s${i}`}>
              {item.section}
            </div>
          ) : allowed(item, user) ? (
            <NavLink
              key={item.to}
              to={item.to!}
              end={item.end === true}
              className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
            >
              <span className="nav-icon" aria-hidden="true">{item.icon}</span>
              {item.label}
            </NavLink>
          ) : null
        )}

        <div className="sidebar-footer">
          <div style={{ fontWeight: 600, marginTop: 10 }}>{user?.username ?? " - "}</div>
          <div style={{ fontSize: "12px", color: "var(--muted)" }}>{user?.role ?? ""}</div>
          <LanguageSwitcher />
          <button className="btn btn-sm" style={{ marginTop: 10, width: "100%" }} onClick={logout}>
            Sign Out
          </button>
        </div>
      </aside>

      <main className="main" role="main">
        {user ? <Outlet /> : <div className="page">Loading…</div>}
      </main>
    </div>
  );
}