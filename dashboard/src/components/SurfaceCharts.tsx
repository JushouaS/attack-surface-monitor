import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { DriftEvent, Scan, Target } from "../types";

interface SurfaceChartsProps {
  targets: Target[];
  latestScanByTarget: Record<string, Scan | undefined>;
  driftEvents: DriftEvent[];
}

const SEVERITY_COLORS: Record<string, string> = {
  HIGH: "#f43f5e",
  MEDIUM: "#f59e0b",
  LOW: "#38bdf8",
};

export function SurfaceCharts({
  targets,
  latestScanByTarget,
  driftEvents,
}: SurfaceChartsProps) {
  const portData = targets.map((t) => ({
    name: t.name,
    openPorts: latestScanByTarget[t.id]?.open_ports_count ?? 0,
  }));

  const severityCounts = ["HIGH", "MEDIUM", "LOW"].map((sev) => ({
    severity: sev,
    count: driftEvents.filter((e) => e.severity === sev).length,
  }));

  return (
    <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Exposed Ports by Target</h2>
            <p className="text-xs text-slate-400">Latest successful Nmap scan per host</p>
          </div>
        </div>
        <div className="h-52 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={portData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
              <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} tickLine={false} />
              <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={12} tickLine={false} />
              <Tooltip
                cursor={{ fill: "rgba(30, 41, 59, 0.5)" }}
                contentStyle={{
                  backgroundColor: "#0f172a",
                  borderColor: "#334155",
                  borderRadius: "0.5rem",
                  color: "#f8fafc",
                  fontSize: "12px",
                }}
              />
              <Bar dataKey="openPorts" name="Open Ports" fill="#22d3ee" radius={[6, 6, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Drift Events by Severity</h2>
            <p className="text-xs text-slate-400">Distribution across recorded drift alerts</p>
          </div>
        </div>
        <div className="h-52 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={severityCounts} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
              <XAxis dataKey="severity" stroke="#94a3b8" fontSize={12} tickLine={false} />
              <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={12} tickLine={false} />
              <Tooltip
                cursor={{ fill: "rgba(30, 41, 59, 0.5)" }}
                contentStyle={{
                  backgroundColor: "#0f172a",
                  borderColor: "#334155",
                  borderRadius: "0.5rem",
                  color: "#f8fafc",
                  fontSize: "12px",
                }}
              />
              <Bar dataKey="count" name="Events" radius={[6, 6, 0, 0]}>
                {severityCounts.map((entry) => (
                  <Cell key={entry.severity} fill={SEVERITY_COLORS[entry.severity]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </section>
  );
}
