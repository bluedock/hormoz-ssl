import { Navigate, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Certificates from "./pages/Certificates";
import CertificateDetail from "./pages/CertificateDetail";
import Domains from "./pages/Domains";
import ACMEAccounts from "./pages/ACMEAccounts";
import ACMEDirectory from "./pages/ACMEDirectory";
import AuditLog from "./pages/AuditLog";
import Users from "./pages/Users";
import Settings from "./pages/Settings";
import SSHCertificates from "./pages/SSHCertificates";
import EABKeys from "./pages/EABKeys";
import Transparency from "./pages/Transparency";
import DNSChallenges from "./pages/DNSChallenges";

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="certificates" element={<Certificates />} />
        <Route path="certificates/:id" element={<CertificateDetail />} />
        <Route path="domains" element={<Domains />} />
        <Route path="acme" element={<ACMEAccounts />} />
        <Route path="acme/directory" element={<ACMEDirectory />} />
        <Route path="audit" element={<AuditLog />} />
        <Route path="users" element={<Users />} />
        <Route path="settings" element={<Settings />} />
        <Route path="ssh" element={<SSHCertificates />} />
        <Route path="eab" element={<EABKeys />} />
        <Route path="transparency" element={<Transparency />} />
        <Route path="challenges" element={<DNSChallenges />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
