import React, { useMemo, useState } from "react";
import { Activity } from "lucide-react";
import { formatShortClock } from "../utils/format";

export default function RiskChart({ history, threshold = 60, calmLimit = 30 }) {
  const [hoverIdx, setHoverIdx] = useState(null);

  const width = 760;
  const height = 220;
  const pad = { top: 18, right: 20, bottom: 30, left: 42 };
  const innerW = width - pad.left - pad.right;
  const innerH = height - pad.top - pad.bottom;

  const { startTs, endTs, points, alerts, maxY, isLiveWindow } = useMemo(() => {
    const pts = history?.points || [];
    const als = history?.alerts || [];
    const s = history?.start_ts ?? Date.now() / 1000 - 60;
    const e = history?.end_ts ?? Date.now() / 1000;
    const peak = Math.max(threshold + 30, ...pts.map((p) => p.score || 0), 90);
    // Round peak up to nice multiple of 30
    const niceMax = Math.ceil(peak / 30) * 30;
    return {
      startTs: s,
      endTs: e,
      points: pts,
      alerts: als,
      maxY: niceMax,
      isLiveWindow: history?.is_live_window ?? true,
    };
  }, [history, threshold]);

  const span = Math.max(1, endTs - startTs);
  const xOf = (ts) => pad.left + ((ts - startTs) / span) * innerW;
  const yOf = (val) => pad.top + innerH - (Math.min(maxY, Math.max(0, val)) / maxY) * innerH;

  // Build step-like polyline anchored from startTs at 0 to endTs
  const pathData = useMemo(() => {
    if (!points.length) {
      const y0 = yOf(0);
      return {
        line: `M ${pad.left} ${y0} L ${pad.left + innerW} ${y0}`,
        area: `M ${pad.left} ${y0} L ${pad.left + innerW} ${y0} L ${pad.left + innerW} ${pad.top + innerH} L ${pad.left} ${pad.top + innerH} Z`,
      };
    }
    const coords = [{ x: pad.left, y: yOf(0) }];
    for (const p of points) {
      coords.push({ x: xOf(p.ts), y: yOf(p.score) });
    }
    const last = points[points.length - 1];
    // Hold last score for up to 10s (SCORE_WINDOW), then decay back to 0
    const decayTs = Math.min(endTs, last.ts + 10);
    coords.push({ x: xOf(decayTs), y: yOf(last.score) });
    if (endTs > last.ts + 10) {
      coords.push({ x: xOf(endTs), y: yOf(0) });
    }

    const line = coords.map((c, i) => `${i === 0 ? "M" : "L"} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(" ");
    const area = `${line} L ${coords[coords.length - 1].x.toFixed(1)} ${(pad.top + innerH).toFixed(1)} L ${pad.left} ${(pad.top + innerH).toFixed(1)} Z`;
    return { line, area };
  }, [points, startTs, endTs, maxY]);

  const yTicks = [0, calmLimit, threshold, maxY].filter((v, i, arr) => arr.indexOf(v) === i);
  const xTicks = [0, 0.25, 0.5, 0.75, 1].map((f) => startTs + f * span);
  const hovered = hoverIdx !== null ? points[hoverIdx] : null;

  return (
    <div className="panel chart-panel">
      <div className="panel-header">
        <div className="panel-title">
          <Activity size={16} className="icon-cyan" />
          <span>Risk Score Timeline (60s Sliding Window)</span>
        </div>
        <div className="chart-legend">
          <span className={`pill ${isLiveWindow ? "pill-live" : "pill-muted"}`}>
            {isLiveWindow ? "LIVE WINDOW" : "LAST CAPTURED WINDOW"}
          </span>
          <span className="legend-item">
            <span className="dot dot-red" /> Alert ≥ {threshold}
          </span>
          <span className="legend-item">
            <span className="dot dot-amber" /> Recovery Pause ≥ {calmLimit}
          </span>
        </div>
      </div>

      <div className="chart-wrap">
        <svg viewBox={`0 0 ${width} ${height}`} className="risk-svg" preserveAspectRatio="none">
          <defs>
            <linearGradient id="riskFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#ef4444" stopOpacity="0.38" />
              <stop offset="55%" stopColor="#f59e0b" stopOpacity="0.16" />
              <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.02" />
            </linearGradient>
          </defs>

          {/* Horizontal grid & threshold lines */}
          {yTicks.map((v) => {
            const y = yOf(v);
            const isAlert = v === threshold;
            const isCalm = v === calmLimit;
            return (
              <g key={v}>
                <line
                  x1={pad.left}
                  y1={y}
                  x2={pad.left + innerW}
                  y2={y}
                  stroke={isAlert ? "#ef4444" : isCalm ? "#f59e0b" : "#1e293b"}
                  strokeWidth={isAlert || isCalm ? 1.3 : 1}
                  strokeDasharray={isAlert ? "6 4" : isCalm ? "4 4" : undefined}
                  opacity={isAlert || isCalm ? 0.85 : 0.8}
                />
                <text
                  x={pad.left - 8}
                  y={y + 4}
                  textAnchor="end"
                  className={`axis-label ${isAlert ? "axis-red" : isCalm ? "axis-amber" : ""}`}
                >
                  {v}
                </text>
              </g>
            );
          })}

          {/* X-axis ticks */}
          {xTicks.map((ts, i) => (
            <text
              key={i}
              x={xOf(ts)}
              y={height - 8}
              textAnchor={i === 0 ? "start" : i === xTicks.length - 1 ? "end" : "middle"}
              className="axis-label"
            >
              {formatShortClock(ts)}
            </text>
          ))}

          {/* Area and line */}
          <path d={pathData.area} fill="url(#riskFill)" />
          <path d={pathData.line} fill="none" stroke="#38bdf8" strokeWidth="2.2" strokeLinejoin="round" />

          {/* Alert vertical markers */}
          {alerts.map((al, i) => {
            const x = xOf(al.ts);
            return (
              <g key={i}>
                <line
                  x1={x}
                  y1={pad.top}
                  x2={x}
                  y2={pad.top + innerH}
                  stroke="#f43f5e"
                  strokeWidth="1.8"
                  strokeDasharray="3 3"
                />
                <rect x={x - 22} y={pad.top} width="44" height="16" rx="4" fill="#be123c" />
                <text x={x} y={pad.top + 11.5} textAnchor="middle" fill="#fff" fontSize="9.5" fontWeight="700">
                  ALERT
                </text>
              </g>
            );
          })}

          {/* Interactive points */}
          {points.map((p, idx) => {
            const cx = xOf(p.ts);
            const cy = yOf(p.score);
            const color = p.points >= 50 ? "#f43f5e" : p.points > 0 ? "#f59e0b" : "#38bdf8";
            return (
              <circle
                key={idx}
                cx={cx}
                cy={cy}
                r={hoverIdx === idx ? 5.5 : p.points > 0 ? 3.8 : 2.3}
                fill={color}
                stroke="#0b1120"
                strokeWidth="1.2"
                onMouseEnter={() => setHoverIdx(idx)}
                onMouseLeave={() => setHoverIdx(null)}
                style={{ cursor: "pointer" }}
              />
            );
          })}
        </svg>

        {hovered && (
          <div className="chart-tooltip">
            <span className="mono">{formatShortClock(hovered.ts)}</span> ·{" "}
            <strong>Score {hovered.score}</strong>{" "}
            {hovered.points > 0 && <span className="text-amber">(+{hovered.points} pts)</span>} ·{" "}
            <span className="mono">{hovered.action}</span>{" "}
            <span className="text-muted">{hovered.path}</span>
          </div>
        )}
      </div>
    </div>
  );
}
