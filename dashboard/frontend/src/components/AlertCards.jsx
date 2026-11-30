import React, { useState } from "react";
import { AlertTriangle, Check, Copy, Cpu, ShieldAlert, Terminal } from "lucide-react";
import { formatBytes, formatClock } from "../utils/format";

function responseBadge(response) {
  const r = (response || "").toLowerCase();
  if (r.startsWith("suspended")) return { cls: "badge-success", label: response };
  if (r.includes("attributing")) return { cls: "badge-danger pulse", label: "ATTRIBUTING..." };
  if (r.includes("ambiguous") || r.includes("no suspect")) return { cls: "badge-warn", label: response };
  if (r.includes("dry")) return { cls: "badge-neutral", label: "DRY RUN (not suspended)" };
  return { cls: "badge-neutral", label: response || "logged" };
}

export default function AlertCards({ alerts }) {
  const [copiedId, setCopiedId] = useState(null);

  const copyCmd = (id, pid) => {
    const cmd = `python tools\\resume.py ${pid}`;
    navigator.clipboard?.writeText(cmd);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  return (
    <div className="panel">
      <div className="panel-header">
        <div className="panel-title">
          <ShieldAlert size={16} className="icon-red" />
          <span>Intrusion Alerts &amp; Process Attribution</span>
        </div>
        <span className="count-chip">{alerts.length} alert(s)</span>
      </div>

      {alerts.length === 0 ? (
        <div className="empty-state">
          No alerts recorded yet. Normal user activity triggers 0 alerts; canary touches or ≥60 risk points trigger immediate containment.
        </div>
      ) : (
        <div className="alerts-list">
          {alerts.map((al) => {
            const badge = responseBadge(al.response);
            const reasons = Object.entries(al.reasons || {});
            const isSlow = Boolean(al.reasons?.slow_rule);
            const topSuspect = al.suspects?.[0];
            const isSuspended = (al.response || "").toLowerCase().startsWith("suspended");

            return (
              <div key={al.id ?? al.ts} className="alert-card">
                <div className="alert-top">
                  <div className="alert-title-row">
                    <AlertTriangle size={15} className="icon-red" />
                    <span className="mono alert-time">{formatClock(al.ts)}</span>
                    <span className="score-pill">Score {al.score}</span>
                    <span className="rule-tag">{isSlow ? "Slow Rule (8+ jumps/60s)" : "Fast Rule (≥60 / 10s)"}</span>
                  </div>
                  <span className={`badge ${badge.cls}`}>{badge.label}</span>
                </div>

                {/* Triggering Signals */}
                <div className="reasons-row">
                  {reasons.map(([name, count]) => (
                    <span key={name} className={`signal-pill signal-${name}`}>
                      {name.replace(/_/g, " ")} ×{count}
                    </span>
                  ))}
                  {al.decide_s !== null && al.decide_s !== undefined && (
                    <span className="decide-time">decided in {al.decide_s}s</span>
                  )}
                </div>

                {/* Attribution */}
                <div className="attrib-box">
                  <div className="attrib-header">
                    <span className="attrib-label">
                      <Cpu size={13} /> Suspect Attribution
                    </span>
                    {al.expected_bytes > 0 && (
                      <span className="text-muted mono small">
                        Damaged volume: ~{formatBytes(al.expected_bytes)}
                      </span>
                    )}
                  </div>

                  {al.process ? (
                    <div className="suspect-main">
                      <div>
                        <strong className="mono text-cyan">
                          {al.process}
                        </strong>{" "}
                        <span className="mono text-muted">(PID {al.pid})</span>
                      </div>
                      {topSuspect && (
                        <div className="match-wrap">
                          <span className="mono small">
                            wrote {formatBytes(topSuspect.written_bytes)} · match{" "}
                            <strong>{Math.round((topSuspect.match || 0) * 100)}%</strong>
                          </span>
                          <div className="match-bar">
                            <div
                              className="match-fill"
                              style={{ width: `${Math.min(100, Math.round((topSuspect.match || 0) * 100))}%` }}
                            />
                          </div>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="text-muted small">
                      No clear single suspect exceeded confidence margin ({al.response || "evaluating"}).
                    </div>
                  )}

                  {al.suspects && al.suspects.length > 1 && (
                    <div className="runner-ups">
                      Runner-up:{" "}
                      {al.suspects
                        .slice(1)
                        .map((s) => `${s.name}(${s.pid}) ${formatBytes(s.written_bytes)} match=${s.match}`)
                        .join(", ")}
                    </div>
                  )}
                </div>

                {/* Files involved & Resume command */}
                <div className="alert-footer">
                  <div className="files-involved">
                    {al.files_involved?.length > 0 && (
                      <span className="text-muted small">
                        {al.files_involved.length} file(s) in window:{" "}
                        <span className="mono">{al.files_involved.slice(0, 2).join(", ")}</span>
                        {al.files_involved.length > 2 ? ` +${al.files_involved.length - 2} more` : ""}
                      </span>
                    )}
                  </div>

                  {isSuspended && al.pid && (
                    <button
                      type="button"
                      className="resume-cmd-btn"
                      onClick={() => copyCmd(al.id ?? al.ts, al.pid)}
                      title="Copy undo command (fail-safe resume)"
                    >
                      <Terminal size={12} />
                      <span className="mono">python tools\resume.py {al.pid}</span>
                      {copiedId === (al.id ?? al.ts) ? <Check size={12} className="icon-green" /> : <Copy size={12} />}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
