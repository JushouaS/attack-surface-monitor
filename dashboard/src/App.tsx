import { useCallback, useEffect, useMemo, useState } from "react";
import { Loader2, Plus, Radar, RefreshCw, Shield } from "lucide-react";
import { api } from "./api";
import { AddTargetModal } from "./components/AddTargetModal";
import { DriftTable } from "./components/DriftTable";
import { KpiRow } from "./components/KpiRow";
import { SurfaceCharts } from "./components/SurfaceCharts";
import { TargetCard } from "./components/TargetCard";
import type {
  DriftEvent,
  DriftEventType,
  HealthResponse,
  MetricsSummary,
  Scan,
  Severity,
  Target,
  TargetCreatePayload,
} from "./types";

export default function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [summary, setSummary] = useState<MetricsSummary | null>(null);
  const [targets, setTargets] = useState<Target[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [driftEvents, setDriftEvents] = useState<DriftEvent[]>([]);

  const [eventTypeFilter, setEventTypeFilter] = useState<DriftEventType | "">("");
  const [severityFilter, setSeverityFilter] = useState<Severity | "">("");

  const [loading, setLoading] = useState(true);
  const [scanningTargetIds, setScanningTargetIds] = useState<Record<string, boolean>>({});
  const [runningAll, setRunningAll] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      setError(null);
      const [healthRes, summaryRes, targetsRes, scansRes, driftRes] = await Promise.all([
        api.getHealth(),
        api.getSummary(),
        api.getTargets(),
        api.getScans(),
        api.getDriftEvents({
          eventType: eventTypeFilter,
          severity: severityFilter,
        }),
      ]);
      setHealth(healthRes);
      setSummary(summaryRes);
      setTargets(targetsRes);
      setScans(scansRes);
      setDriftEvents(driftRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to reach monitor-api");
    } finally {
      setLoading(false);
    }
  }, [eventTypeFilter, severityFilter]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const targetsById = useMemo(
    () => Object.fromEntries(targets.map((t) => [t.id, t])),
    [targets]
  );

  const latestScanByTarget = useMemo(() => {
    const map: Record<string, Scan | undefined> = {};
    for (const scan of scans) {
      if (!map[scan.target_id]) {
        map[scan.target_id] = scan;
      }
    }
    return map;
  }, [scans]);

  const handleScanTarget = async (targetId: string) => {
    setScanningTargetIds((prev) => ({ ...prev, [targetId]: true }));
    try {
      await api.scanTarget(targetId);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setScanningTargetIds((prev) => ({ ...prev, [targetId]: false }));
    }
  };

  const handleRunAllScans = async () => {
    setRunningAll(true);
    try {
      await api.runAllScans();
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Bulk scan failed");
    } finally {
      setRunningAll(false);
    }
  };

  const handleCreateTarget = async (payload: TargetCreatePayload) => {
    await api.createTarget(payload);
    await loadData();
  };

  const handleDeleteTarget = async (targetId: string) => {
    try {
      await api.deleteTarget(targetId);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete target");
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-slate-50">
                Attack Surface Monitor
              </h1>
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <span
                  className={`h-2 w-2 rounded-full ${
                    health?.status === "ok"
                      ? "bg-emerald-400"
                      : health
                        ? "bg-amber-400"
                        : "bg-slate-600"
                  }`}
                />
                <span>
                  API: {health ? health.status.toUpperCase() : "connecting..."}
                  {health?.nmap_version ? ` · ${health.nmap_version.split(" (")[0]}` : ""}
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void loadData()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-slate-700 hover:text-slate-100"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => void handleRunAllScans()}
              disabled={runningAll}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20 disabled:opacity-50"
            >
              {runningAll ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Radar className="h-3.5 w-3.5" />
              )}
              {runningAll ? "Scanning All..." : "Run All Scans"}
            </button>
            <button
              type="button"
              onClick={() => setModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
            >
              <Plus className="h-3.5 w-3.5" />
              Add Target
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
            {error}
          </div>
        )}

        <KpiRow summary={summary} loading={loading} />

        <SurfaceCharts
          targets={targets}
          latestScanByTarget={latestScanByTarget}
          driftEvents={driftEvents}
        />

        <section>
          <div className="mb-3 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Monitored Targets</h2>
              <p className="text-xs text-slate-400">
                Isolated lab hosts and explicitly authorized endpoints
              </p>
            </div>
          </div>

          {targets.length === 0 && !loading ? (
            <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-10 text-center text-sm text-slate-400">
              No targets configured. Click &ldquo;Add Target&rdquo; to begin monitoring.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {targets.map((target) => (
                <TargetCard
                  key={target.id}
                  target={target}
                  latestScan={latestScanByTarget[target.id]}
                  scanning={!!scanningTargetIds[target.id] || runningAll}
                  onScanNow={(id) => void handleScanTarget(id)}
                  onDelete={(id) => void handleDeleteTarget(id)}
                />
              ))}
            </div>
          )}
        </section>

        <DriftTable
          events={driftEvents}
          targetsById={targetsById}
          eventTypeFilter={eventTypeFilter}
          severityFilter={severityFilter}
          onEventTypeChange={setEventTypeFilter}
          onSeverityChange={setSeverityFilter}
        />
      </main>

      <AddTargetModal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        onCreate={handleCreateTarget}
      />
    </div>
  );
}
