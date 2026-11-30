/**
 * ControlPanel.jsx
 * Dashboard control panel — guard status, action buttons, command log.
 * Props:
 *   vmGuard    {object|null}  vm_guard status from /api/stats
 *   commands   {array}        last N commands from /api/commands
 *   onAction   {function}     (action, params?) => void  — posts to /api/commands
 */
import { useState } from "react";
import {
  ShieldCheck, ShieldOff, RefreshCw, RotateCcw, Trash2, Play, Loader2
} from "lucide-react";

const STATUS_COLORS = {
  pending: "#f59e0b",
  running: "#3b82f6",
  done:    "#22c55e",
  failed:  "#ef4444",
};

function GuardPill({ vmGuard }) {
  const online =
    vmGuard &&
    vmGuard.state === "online" &&
    Date.now() / 1000 - (vmGuard.last_seen || 0) < 10;

  return (
    <span
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "6px",
        padding: "4px 12px",
        borderRadius: "9999px",
        fontSize: "0.78rem",
        fontWeight: 600,
        background: online ? "rgba(34,197,94,0.15)" : "rgba(239,68,68,0.15)",
        color: online ? "#22c55e" : "#ef4444",
        border: `1px solid ${online ? "#22c55e44" : "#ef444444"}`,
        userSelect: "none",
      }}
    >
      {online ? (
        <ShieldCheck size={14} />
      ) : (
        <ShieldOff size={14} />
      )}
      {online
        ? `VM Guard Online (${vmGuard.meta?.host ?? "unknown"})`
        : "VM Guard Offline"}
    </span>
  );
}

function ActionBtn({ icon: Icon, label, color, onClick, loading, disabled }) {
  return (
    <button
      onClick={onClick}
      disabled={disabled || loading}
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "6px",
        padding: "7px 16px",
        borderRadius: "8px",
        fontSize: "0.82rem",
        fontWeight: 600,
        cursor: disabled || loading ? "not-allowed" : "pointer",
        opacity: disabled || loading ? 0.5 : 1,
        background: color + "22",
        color: color,
        border: `1px solid ${color}44`,
        transition: "opacity .2s",
      }}
    >
      {loading ? <Loader2 size={14} className="spin" /> : <Icon size={14} />}
      {label}
    </button>
  );
}

export default function ControlPanel({ vmGuard, commands, onAction }) {
  const [busy, setBusy] = useState(null); // tracks which action is in-flight

  async function fire(action, params) {
    setBusy(action);
    try {
      await onAction(action, params);
    } finally {
      // Keep spinner until a command-log refresh shows it's no longer pending
      setTimeout(() => setBusy(null), 1500);
    }
  }

  return (
    <div
      style={{
        background: "var(--card)",
        border: "1px solid var(--border)",
        borderRadius: "12px",
        padding: "16px 20px",
        display: "flex",
        flexDirection: "column",
        gap: "14px",
      }}
    >
      {/* Header row */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: "10px",
        }}
      >
        <span
          style={{
            fontWeight: 700,
            fontSize: "0.9rem",
            color: "var(--fg)",
            letterSpacing: ".04em",
            textTransform: "uppercase",
          }}
        >
          Control Panel
        </span>
        <GuardPill vmGuard={vmGuard} />
      </div>

      {/* Action buttons */}
      <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
        <ActionBtn
          icon={RotateCcw}
          label="Restore Damaged Files"
          color="#22c55e"
          loading={busy === "restore"}
          onClick={() => fire("restore")}
        />
        <ActionBtn
          icon={Trash2}
          label="Reset TestData"
          color="#f59e0b"
          loading={busy === "reset_testdata"}
          onClick={() => fire("reset_testdata")}
        />
      </div>

      {/* Command log */}
      {commands && commands.length > 0 && (
        <div>
          <div
            style={{
              fontSize: "0.75rem",
              fontWeight: 600,
              color: "var(--muted)",
              textTransform: "uppercase",
              letterSpacing: ".06em",
              marginBottom: "8px",
            }}
          >
            Command Log
          </div>
          <div
            style={{
              maxHeight: "160px",
              overflowY: "auto",
              display: "flex",
              flexDirection: "column",
              gap: "4px",
            }}
          >
            {commands.map((c) => (
              <div
                key={c.id}
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "10px",
                  padding: "5px 10px",
                  borderRadius: "6px",
                  background: "var(--surface)",
                  fontSize: "0.78rem",
                }}
              >
                <span
                  style={{
                    width: "60px",
                    textAlign: "center",
                    borderRadius: "4px",
                    padding: "1px 6px",
                    fontSize: "0.7rem",
                    fontWeight: 700,
                    color: STATUS_COLORS[c.status] || "#94a3b8",
                    background: (STATUS_COLORS[c.status] || "#94a3b8") + "22",
                  }}
                >
                  {c.status}
                </span>
                <span style={{ color: "var(--fg)", fontWeight: 600, minWidth: 110 }}>
                  {c.action}
                </span>
                <span
                  style={{
                    color: "var(--muted)",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                    flex: 1,
                  }}
                >
                  {c.message || "—"}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * ResumeButton — inline button for use in AlertCards.
 * Posts a "resume" command for a specific PID.
 */
export function ResumeButton({ pid, onAction }) {
  const [loading, setLoading] = useState(false);
  const [done, setDone] = useState(false);

  async function handleClick() {
    setLoading(true);
    try {
      await onAction("resume", { pid });
      setDone(true);
    } finally {
      setLoading(false);
    }
  }

  if (done) {
    return (
      <span style={{ fontSize: "0.75rem", color: "#22c55e", fontWeight: 600 }}>
        ✓ Resumed
      </span>
    );
  }

  return (
    <button
      onClick={handleClick}
      disabled={loading}
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "5px",
        padding: "3px 10px",
        borderRadius: "6px",
        fontSize: "0.75rem",
        fontWeight: 600,
        cursor: loading ? "not-allowed" : "pointer",
        background: "rgba(59,130,246,0.15)",
        color: "#3b82f6",
        border: "1px solid #3b82f644",
      }}
    >
      {loading ? <Loader2 size={12} className="spin" /> : <Play size={12} />}
      Resume PID {pid}
    </button>
  );
}
