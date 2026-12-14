import { useState } from "react";
import { api, type TransparencyLog } from "../lib/api";
import { Alert, CopyButton, Empty, fmtDate, useAsync } from "../components/ui";
import { t } from "../i18n";

// The log of transparency of the authority.
//
// Every certificate that the authority issues goes into the log, and
// every entry holds the hash of the entry before it. A certificate that
// was taken out of the log breaks the chain, and the check of the chain
// says so.
export default function Transparency() {
  const log = useAsync(() => api.get<TransparencyLog>("/transparency/log"), []);
  const [query, setQuery] = useState("");

  const entries = (log.data?.entries ?? []).filter((e) => {
    if (!query) return true;
    const needle = query.toLowerCase();
    return (
      e.subject.toLowerCase().includes(needle) ||
      e.serial.toLowerCase().includes(needle)
    );
  });

  return (
    <>
      <div className="topbar">
        <div>
          <h1 className="page-title">{t("nav.transparency")}</h1>
          <div className="page-sub">{t("transparency.sub")}</div>
        </div>
      </div>

      {log.error && <Alert kind="error">{log.error}</Alert>}

      <div className="grid grid-3" style={{ marginBottom: 18 }}>
        <div className="card stat-accent">
          <div className="card-title">{t("transparency.entries")}</div>
          <div className="card-value">{log.data?.size ?? " - "}</div>
          <div className="card-hint">{t("transparency.entriesHint")}</div>
        </div>
        <div className="card">
          <div className="card-title">{t("transparency.head")}</div>
          <div className="mono" style={{ marginTop: 10, wordBreak: "break-all" }}>
            {log.data?.head || " - "}
          </div>
          {log.data?.head && (
            <div style={{ marginTop: 8 }}>
              <CopyButton value={log.data.head} />
            </div>
          )}
        </div>
        <div className="card">
          <div className="card-title">{t("transparency.algorithm")}</div>
          <div className="card-value mono">{log.data?.algorithm ?? " - "}</div>
          <div className="card-hint">{log.data?.chain}</div>
        </div>
      </div>

      <div className="card">
        <div className="toolbar">
          <input
            aria-label="Search the transparency log"
            placeholder={t("transparency.search")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>

        {log.loading ? (
          <div className="empty"><span className="spinner" /></div>
        ) : log.error ? null : entries.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>{t("transparency.subject")}</th>
                <th>{t("transparency.serial")}</th>
                <th>{t("transparency.valid")}</th>
                <th>{t("transparency.hash")}</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((e) => (
                <tr key={e.id}>
                  <td className="mono">{e.id}</td>
                  <td className="mono">{e.subject}</td>
                  <td className="mono">{e.serial}</td>
                  <td className="mono">
                    {fmtDate(e.not_before)} → {fmtDate(e.not_after)}
                  </td>
                  <td className="mono" style={{ wordBreak: "break-all" }}>
                    {e.entry_hash}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>{t("transparency.empty")}</Empty>
        )}
      </div>
    </>
  );
}
