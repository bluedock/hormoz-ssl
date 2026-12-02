import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useEffect, useState } from "react";
import { api, getToken, setToken, type User } from "../lib/api";

const NAV = [
  { section: "Overview" },
  { to: "/", label: "Dashboard", icon: "◈", end: true },
  { to: "/certificates", label: "Certificates", icon: "▤" },
  { to: "/domains", label: "Domains", icon: "◉" },
  { section: "ACME" },
  { to: "/acme", label: "ACME Accounts", icon: "⚿" },
  { to: "/acme/directory", label: "Directory", icon: "⌘" },
  { section: "Trust" },
  { to: "/ssh", label: "SSH Certificates", icon: "⇄" },
  { to: "/eab", label: "ACME Bindings", icon: "⊛" },
  { section: "Administration" },
  { to: "/audit", label: "Audit Log", icon: "≡" },
  { to: "/users", label: "Users", icon: "☺" },
  { to: "/settings", label: "Settings", icon: "⚙" },
];

export default function Layout() {
  const [user, setUser] = useState<User | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    if (!getToken()) {
      navigate("/login");
      return;
    }
    api
      .get<User>("/auth/me")
      .then(setUser)
      .catch(() => {
        setToken(null);
        navigate("/login");
      });
  }, [navigate]);

  const logout = async () => {
    try {
      await api.post("/auth/logout");
    } catch {
      /* session dropped locally regardless */
    }
    setToken(null);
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
          "section" in item ? (
            <div className="nav-section" key={`s${i}`} aria-hidden="true">
              {item.section}
            </div>
          ) : (
            <NavLink
              key={item.to}
              to={item.to}
              end={("end" in item ? item.end : false) as boolean}
              className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
            >
              <span className="nav-icon" aria-hidden="true">{item.icon}</span>
              {item.label}
            </NavLink>
          )
        )}

        <div className="sidebar-footer">
          <div style={{ fontWeight: 600, marginTop: 10 }}>{user?.username ?? "—"}</div>
          <div style={{ fontSize: "12px", color: "var(--muted)" }}>{user?.role ?? ""}</div>
          <button className="btn btn-sm" style={{ marginTop: 10, width: "100%" }} onClick={logout}>
            Sign Out
          </button>
        </div>
      </aside>

      <main className="main" role="main">
        <Outlet />
      </main>
    </div>
  );
}