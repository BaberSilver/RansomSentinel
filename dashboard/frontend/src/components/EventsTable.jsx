import React, { useState } from "react";
import { FileWarning } from "lucide-react";
import { formatClock } from "../utils/format";

export default function EventsTable({ events }) {
  const [onlyScoring, setOnlyScoring] = useState(false);

  const rows = onlyScoring ? events.filter((e) => (e.points || 0) > 0) : events;

  const rowClass = (ev) => {
    if (ev.points >= 50) return "ev-row-critical";
    if (ev.points > 0) return "ev-row-warn";
    return "";
  };

  return (
    <div className="panel">
      <div className="panel-header">
        <div className="panel-title">
          <FileWarning size={16} className="icon-amber" />
          <span>Live File Event Stream (Latest 50)</span>
        </div>
        <div className="filter-group">
          <button
            type="button"
            className={`tab-btn ${!onlyScoring ? "active" : ""}`}
            onClick={() => setOnlyScoring(false)}
          >
            All ({events.length})
          </button>
          <button
            type="button"
            className={`tab-btn ${onlyScoring ? "active" : ""}`}
            onClick={() => setOnlyScoring(true)}
          >
            Suspicious (+pts)
          </button>
        </div>
      </div>

      {rows.length === 0 ? (
        <div className="empty-state">
          No file events captured yet. Waiting for detector telemetry from <span className="mono">C:\TestData</span>.
        </div>
      ) : (
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Action</th>
                <th>Entropy H</th>
                <th>Points</th>
                <th>Score</th>
                <th>File Path</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, 50).map((ev, idx) => {
                const ent = ev.entropy;
                const entPct = ent !== null && ent !== undefined ? Math.min(100, (ent / 8) * 100) : 0;
                const highEnt = ent !== null && ent !== undefined && ent >= 7.5;
                return (
                  <tr key={ev.id ?? `${ev.ts}-${idx}`} className={rowClass(ev)}>
                    <td className="mono nowrap">{formatClock(ev.ts)}</td>
                    <td>
                      <span className={`action-tag action-${ev.action}`}>{ev.action}</span>
                    </td>
                    <td>
                      {ent !== null && ent !== undefined ? (
                        <div className="entropy-cell">
                          <span className={`mono ${highEnt ? "text-red" : ""}`}>{ent.toFixed(2)}</span>
                          <div className="entropy-bar">
                            <div
                              className={`entropy-fill ${highEnt ? "fill-red" : "fill-cyan"}`}
                              style={{ width: `${entPct}%` }}
                            />
                          </div>
                        </div>
                      ) : (
                        <span className="text-muted mono">—</span>
                      )}
                    </td>
                    <td className="mono">
                      {ev.points > 0 ? (
                        <span className={ev.points >= 50 ? "pts-crit" : "pts-warn"}>+{ev.points}</span>
                      ) : (
                        <span className="text-muted">0</span>
                      )}
                    </td>
                    <td className="mono">
                      <span className={ev.score >= 60 ? "text-red bold" : ev.score >= 30 ? "text-amber" : ""}>
                        {ev.score}
                      </span>
                    </td>
                    <td className="mono path-cell" title={ev.dest ? `${ev.path} → ${ev.dest}` : ev.path}>
                      <span>{ev.path}</span>
                      {ev.dest && <span className="text-amber"> → {ev.dest}</span>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
