import React, { useState } from "react";
import { ArchiveRestore, CheckCircle2, Lock, ShieldCheck, XCircle } from "lucide-react";
import { formatBytes, formatClock, formatDateTime, shortHash } from "../utils/format";

export default function RecoveryPanel({ recoveries, backups }) {
  const [selectedIdx, setSelectedIdx] = useState(0);

  const report = recoveries[selectedIdx] || recoveries[0] || null;
  const agent = backups?.agent;
  const backupEvents = backups?.events || [];

  return (
    <div className="recovery-grid">
      {/* Left/Main: Restore Reports & SHA-256 Proof */}
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <ArchiveRestore size={16} className="icon-green" />
            <span>Recovery Made &amp; SHA-256 Verification Proof</span>
          </div>
          {recoveries.length > 0 && (
            <div className="filter-group">
              {recoveries.slice(0, 4).map((r, i) => (
                <button
                  key={r.id ?? i}
                  type="button"
                  className={`tab-btn ${i === selectedIdx ? "active" : ""}`}
                  onClick={() => setSelectedIdx(i)}
                >
                  Run #{recoveries.length - i} ({r.recovery_success_pct}%)
                </button>
              ))}
            </div>
          )}
        </div>

        {!report ? (
          <div className="empty-state">
            No restore reports yet. After an attack, run{" "}
            <span className="mono">tools\restore.py</span> as <span className="mono">sentinel-svc</span> (or click{" "}
            <strong>Run Demo Attack + Recovery</strong>) to verify restored files and SHA-256 hashes.
          </div>
        ) : (
          <div className="recovery-body">
            {/* Recovery Summary Banner */}
            <div className={`recovery-banner ${report.failures?.length ? "banner-warn" : "banner-ok"}`}>
              <div className="recovery-banner-left">
                <div className="success-pct">
                  {report.recovery_success_pct.toFixed(1)}%
                  <span className="success-sub">Recovery Success</span>
                </div>
                <div className="recovery-meta">
                  <div>
                    <strong>{report.verified}</strong> / <strong>{report.damaged}</strong> damaged files restored &amp; SHA-256 verified
                  </div>
                  <div className="text-muted small">
                    Restored at {formatDateTime(report.ts)} · Backup cutoff before alert{" "}
                    <span className="mono">{formatClock(report.cutoff)}</span> · Source:{" "}
                    <span className="mono">{report.source}</span>
                  </div>
                </div>
              </div>
              <div className="recovery-counters">
                <div className="mini-stat">
                  <span className="mini-val">{report.files_checked}</span>
                  <span className="mini-lbl">Checked</span>
                </div>
                <div className="mini-stat">
                  <span className="mini-val">{report.already_ok}</span>
                  <span className="mini-lbl">Intact</span>
                </div>
                <div className="mini-stat">
                  <span className="mini-val text-amber">{report.damaged}</span>
                  <span className="mini-lbl">Damaged</span>
                </div>
                <div className="mini-stat">
                  <span className="mini-val text-green">{report.verified}</span>
                  <span className="mini-lbl">Verified</span>
                </div>
                <div className="mini-stat">
                  <span className="mini-val text-cyan">{report.quarantined?.length || 0}</span>
                  <span className="mini-lbl">Quarantined</span>
                </div>
                <div className="mini-stat">
                  <span className={`mini-val ${report.failures?.length ? "text-red" : ""}`}>
                    {report.failures?.length || 0}
                  </span>
                  <span className="mini-lbl">Failures</span>
                </div>
              </div>
            </div>

            {/* Per-file SHA-256 verification table */}
            {report.files && report.files.length > 0 ? (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Protected File</th>
                      <th>Damage</th>
                      <th>Found Before</th>
                      <th>Expected SHA-256</th>
                      <th>Quarantined Leftover</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.files.map((f, idx) => (
                      <tr key={idx}>
                        <td className="mono">{f.file}</td>
                        <td>
                          <span className={`action-tag ${f.problem === "missing" ? "action-deleted" : "action-modified"}`}>
                            {f.problem}
                          </span>
                        </td>
                        <td className="mono text-muted" title={f.sha256_found_before || "missing"}>
                          {f.sha256_found_before ? shortHash(f.sha256_found_before) : "missing / renamed"}
                        </td>
                        <td className="mono text-cyan" title={f.sha256_expected}>
                          {shortHash(f.sha256_expected)}
                        </td>
                        <td className="mono text-amber">
                          {f.quarantined?.length ? f.quarantined.join(", ") : "—"}
                        </td>
                        <td>
                          {f.verified ? (
                            <span className="verify-badge ok">
                              <CheckCircle2 size={13} /> Restored + SHA-256 Verified
                            </span>
                          ) : (
                            <span className="verify-badge fail" title={f.error}>
                              <XCircle size={13} /> {f.error || "Failed"}
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="empty-state">All {report.files_checked} files were already intact; 0 needed restoration.</div>
            )}

            {report.no_backup_files?.length > 0 && (
              <div className="unprotected-note">
                Unprotected files with no backup before cutoff: {report.no_backup_files.join(", ")}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Right: Recovery Store & Guardrails */}
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <Lock size={16} className="icon-cyan" />
            <span>Recovery Store &amp; Clean-Backup Guardrails</span>
          </div>
          <span className={`pill ${agent?.state === "paused" ? "pill-warn" : agent ? "pill-ok" : "pill-muted"}`}>
            {agent ? agent.state.toUpperCase() : "NO HEARTBEAT"}
          </span>
        </div>

        <div className="guardrail-cards">
          <div className="guard-box">
            <span className="guard-lbl">Files Protected</span>
            <strong className="guard-val">{agent?.files_protected ?? 0}</strong>
          </div>
          <div className="guard-box">
            <span className="guard-lbl">Stored Versions</span>
            <strong className="guard-val">{agent?.versions_stored ?? 0}</strong>
          </div>
          <div className="guard-box">
            <span className="guard-lbl">Encrypted Refused</span>
            <strong className="guard-val text-amber">{backups?.refused_total ?? 0}</strong>
          </div>
        </div>

        <div className="acl-banner">
          <ShieldCheck size={15} className="icon-green" />
          <div>
            <strong>Access Control &amp; Clean Rules:</strong> Owned by <span className="mono">sentinel-svc</span> +{" "}
            <span className="mono">SYSTEM</span> (normal user gets Access Denied). Pauses when score ≥ 30 or within 30s of alert; refuses <span className="mono">.sim/.locked</span> and encrypted entropy jumps.
            {agent?.reason && <div className="text-muted small">Agent state reason: {agent.reason}</div>}
          </div>
        </div>

        <div className="backup-feed">
          <div className="feed-title">Recent Store Activity</div>
          {backupEvents.length === 0 ? (
            <div className="empty-state small">No backup agent events yet.</div>
          ) : (
            <div className="feed-list">
              {backupEvents.slice(0, 25).map((b, idx) => (
                <div key={b.id ?? idx} className={`feed-item feed-${b.kind}`}>
                  <span className="mono feed-time">{formatClock(b.ts)}</span>
                  <span className={`kind-badge kind-${b.kind}`}>{b.kind.replace("_", " ")}</span>
                  <span className="mono feed-path">{b.relpath || b.reason}</span>
                  <span className="feed-extra text-muted small">
                    {b.kind === "backed_up" && b.size ? `${formatBytes(b.size)} · H=${b.entropy ?? "?"}` : b.relpath ? b.reason : ""}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
