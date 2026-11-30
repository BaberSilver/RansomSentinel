import React, { useCallback, useEffect, useState } from "react";
import {
  ArchiveRestore,
  FolderSync,
  Pause,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import AlertCards from "./components/AlertCards";
import ControlPanel from "./components/ControlPanel";
import EventsTable from "./components/EventsTable";
import RecoveryPanel from "./components/RecoveryPanel";
import RiskChart from "./components/RiskChart";
import { formatShortClock } from "./utils/format";

async function fetchJson(url, opts) {
  const res = await fetch(url, opts);
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

export default function App() {
  const [stats, setStats] = useState(null);
  const [history, setHistory] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [events, setEvents] = useState([]);
  const [recoveries, setRecoveries] = useState([]);
  const [backups, setBackups] = useState(null);
  const [demoState, setDemoState] = useState({ running: false, phase: "idle", message: "" });
  const [commands, setCommands] = useState([]);
  const [polling, setPolling] = useState(true);
  const [tab, setTab] = useState("overview");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const refreshAll = useCallback(async () => {
    try {
      const [st, hist, al, ev, rec, bkp, demo, cmds] = await Promise.all([
        fetchJson("/api/stats"),
        fetchJson("/api/score-history?window=60"),
        fetchJson("/api/alerts?limit=25"),
        fetchJson("/api/events?limit=50"),
        fetchJson("/api/recoveries?limit=20"),
        fetchJson("/api/backups?limit=40"),
        fetchJson("/api/demo/status"),
        fetchJson("/api/commands?limit=10"),
      ]);
      setStats(st);
      setHistory(hist);
      setAlerts(al.alerts || []);
      setEvents(ev.events || []);
      setRecoveries(rec.recoveries || []);
      setBackups(bkp);
      setDemoState(demo);
      setCommands(cmds.commands || []);
      setError("");
    } catch (e) {
      setError(`API unreachable (${e.message})`);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    if (!polling) return undefined;
    const id = setInterval(refreshAll, 1000);
    return () => clearInterval(id);
  }, [polling, refreshAll]);

  const handleRunDemo = async () => {
    setNotice("");
    await fetchJson("/api/demo/run", { method: "POST" });
    setPolling(true);
    refreshAll();
  };

  const handleSyncLocal = async () => {
    try {
      const res = await fetchJson("/api/sync-local", { method: "POST" });
      const imp = res.imported || {};
      setNotice(`Synced from ${res.source}: ${imp.events || 0} events, ${imp.alerts || 0} alerts, ${imp.recoveries || 0} restore reports.`);
      refreshAll();
    } catch (e) {
      setNotice(`Sync failed: ${e.message}`);
    }
  };

  const handleClear = async () => {
    await fetchJson("/api/clear", { method: "POST" });
    setNotice("Dashboard data cleared.");
    refreshAll();
  };

  /** Post an action command to the dashboard queue (picked up by vm_guard.py) */
  const handleAction = async (action, params) => {
    try {
      await fetchJson("/api/commands", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, params: params || null }),
      });
      setNotice(`Command "${action}" queued — VM Guard will execute it shortly.`);
      refreshAll();
    } catch (e) {
      setNotice(`Failed to queue command: ${e.message}`);
    }
  };

  const score = stats?.current_score ?? 0;
  const threshold = stats?.alert_threshold ?? 60;
  const latestRec = stats?.latest_recovery;
  const recoveryPct = latestRec ? `${latestRec.recovery_success_pct.toFixed(1)}%` : "—";

  let posture = { label: "CALM / PROTECTED", cls: "posture-ok", Icon: ShieldCheck };
  if (score >= threshold) {
    posture = { label: "ATTACK DETECTED", cls: "posture-danger", Icon: ShieldAlert };
  } else if (score >= 30 || stats?.recovery_agent?.state === "paused") {
    posture = { label: "ELEVATED / RECOVERY PAUSED", cls: "posture-warn", Icon: Shield };
  } else if (stats?.programs_suspended > 0 && latestRec && latestRec.verified === latestRec.damaged) {
    posture = { label: "CONTAINED & RECOVERED", cls: "posture-ok", Icon: ShieldCheck };
  }
  const PostureIcon = posture.Icon;

  return (
    <div className="app-shell">
      {/* Top Bar */}
      <header className="topbar">
        <div className="brand">
          <div className="brand-logo">
            <Shield size={22} />
          </div>
          <div>
            <h1>RansomSentinel</h1>
            <p className="subtitle">Behaviour-Based Intrusion Detection, Attribution &amp; Verified Recovery</p>
          </div>
        </div>

        <div className="topbar-actions">
          <span className={`posture-pill ${posture.cls}`}>
            <PostureIcon size={15} />
            {posture.label}
          </span>

          <button type="button" className="btn btn-primary" onClick={handleRunDemo} disabled={demoState.running}>
            <Sparkles size={14} />
            {demoState.running ? `Simulating (${demoState.phase})...` : "Run Demo Attack + Recovery"}
          </button>

          <button type="button" className="btn btn-ghost" onClick={handleSyncLocal} title="Import local events.db & restore_*.json">
            <FolderSync size={14} />
            Sync Local
          </button>

          <button
            type="button"
            className={`btn ${polling ? "btn-active" : "btn-ghost"}`}
            onClick={() => setPolling((p) => !p)}
            title="Toggle 1s live polling"
          >
            {polling ? <Pause size={14} /> : <Play size={14} />}
            {polling ? "Live 1s" : "Paused"}
          </button>

          <button type="button" className="btn btn-ghost" onClick={refreshAll} title="Refresh now">
            <RefreshCw size={14} />
          </button>

          <button type="button" className="btn btn-ghost danger-hover" onClick={handleClear} title="Clear dashboard data">
            <Trash2 size={14} />
          </button>
        </div>
      </header>

      {/* Banners */}
      {error && <div className="status-banner banner-error">{error}</div>}
      {demoState.message && demoState.phase !== "idle" && (
        <div className={`status-banner ${demoState.phase === "complete" ? "banner-success" : "banner-info"}`}>
          <strong>Demo Pipeline ({demoState.phase}):</strong> {demoState.message}
        </div>
      )}
      {notice && <div className="status-banner banner-info">{notice}</div>}

      {/* Control Panel — VM Guard actions */}
      <ControlPanel
        vmGuard={stats?.vm_guard ?? null}
        commands={commands}
        onAction={handleAction}
      />

      {/* KPI Row */}
      <section className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Files Watched &amp; Protected</div>
          <div className="kpi-value">{stats?.files_watched ?? 0}</div>
          <div className="kpi-sub">
            {stats?.detector?.watch_dir || "C:\\TestData"} · {stats?.total_events ?? 0} events logged
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Current Risk Score (10s)</div>
          <div className={`kpi-value ${score >= threshold ? "text-red" : score >= 30 ? "text-amber" : "text-cyan"}`}>
            {score} <span className="kpi-denom">/ {threshold}</span>
          </div>
          <div className="kpi-sub">
            Slow rule (60s): {stats?.slow_jumps_60s ?? 0} / 8 entropy jumps
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Detections &amp; Containment</div>
          <div className="kpi-value">
            <span className="text-red">{stats?.total_alerts ?? 0}</span>
            <span className="kpi-denom"> alerts · </span>
            <span className="text-green">{stats?.programs_suspended ?? 0}</span>
            <span className="kpi-denom"> frozen</span>
          </div>
          <div className="kpi-sub">
            {stats?.avg_decide_s !== null && stats?.avg_decide_s !== undefined
              ? `Avg attribution decision: ${stats.avg_decide_s}s`
              : "Last alert: " + (stats?.last_alert_ts ? formatShortClock(stats.last_alert_ts) : "none")}
          </div>
        </div>

        <div className="kpi-card kpi-recovery">
          <div className="kpi-label">Recovery Made (SHA-256 Verified)</div>
          <div className="kpi-value text-green">{recoveryPct}</div>
          <div className="kpi-sub">
            {stats?.total_verified ?? 0} / {stats?.total_damaged ?? 0} damaged verified ·{" "}
            {stats?.total_quarantined ?? 0} quarantined · {stats?.refused_backups ?? 0} encrypted refused
          </div>
        </div>
      </section>

      {/* View Tabs + Component Heartbeats */}
      <div className="toolbar-row">
        <div className="view-tabs">
          <button type="button" className={`view-tab ${tab === "overview" ? "active" : ""}`} onClick={() => setTab("overview")}>
            Detection + Recovery Overview
          </button>
          <button type="button" className={`view-tab ${tab === "detection" ? "active" : ""}`} onClick={() => setTab("detection")}>
            Detection &amp; Events ({alerts.length} alerts)
          </button>
          <button type="button" className={`view-tab ${tab === "recovery" ? "active" : ""}`} onClick={() => setTab("recovery")}>
            <ArchiveRestore size={14} /> Recovery Made ({recoveries.length} runs)
          </button>
        </div>

        <div className="heartbeats">
          <span className="hb-item">
            <span className={`dot ${stats?.detector ? "dot-green" : "dot-slate"}`} />
            Detector:{" "}
            <strong>{stats?.detector ? `${stats.detector.state}${stats.detector.dry_run ? " (dry)" : " (live)"}` : "waiting"}</strong>
          </span>
          <span className="hb-item">
            <span
              className={`dot ${
                stats?.recovery_agent?.state === "paused"
                  ? "dot-amber"
                  : stats?.recovery_agent
                  ? "dot-green"
                  : "dot-slate"
              }`}
            />
            Recovery Agent: <strong>{stats?.recovery_agent ? stats.recovery_agent.state : "waiting"}</strong>
          </span>
        </div>
      </div>

      {/* Main Content */}
      {tab === "overview" && (
        <div className="stack">
          <RiskChart history={history} threshold={threshold} calmLimit={30} />
          <RecoveryPanel recoveries={recoveries} backups={backups} />
          <div className="detection-grid">
            <AlertCards alerts={alerts} />
            <EventsTable events={events} />
          </div>
        </div>
      )}

      {tab === "detection" && (
        <div className="stack">
          <RiskChart history={history} threshold={threshold} calmLimit={30} />
          <div className="detection-grid">
            <AlertCards alerts={alerts} />
            <EventsTable events={events} />
          </div>
        </div>
      )}

      {tab === "recovery" && (
        <div className="stack">
          <RecoveryPanel recoveries={recoveries} backups={backups} />
        </div>
      )}
    </div>
  );
}
