import { Activity, AlertTriangle, Lock, Server } from "lucide-react";
import type { MetricsSummary } from "../types";

interface KpiRowProps {
  summary: MetricsSummary | null;
  loading: boolean;
}

export function KpiRow({ summary, loading }: KpiRowProps) {
  const cards = [
    {
      label: "Monitored Targets",
      value: summary ? String(summary.total_targets) : "—",
      sub: summary ? `${summary.enabled_targets} enabled` : "Loading...",
      icon: Server,
      accent: "text-cyan-400 bg-cyan-500/10 border-cyan-500/20",
    },
    {
      label: "Total Open Ports",
      value: summary ? String(summary.total_open_ports) : "—",
      sub: "Across latest OK scans",
      icon: Activity,
      accent: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
    },
    {
      label: "Drift Events (24h)",
      value: summary ? String(summary.drift_events_24h) : "—",
      sub: summary && summary.drift_events_24h > 0 ? "Requires review" : "Surface stable",
      icon: AlertTriangle,
      accent:
        summary && summary.drift_events_24h > 0
          ? "text-amber-400 bg-amber-500/10 border-amber-500/20"
          : "text-slate-400 bg-slate-800/70 border-slate-700/60",
    },
    {
      label: "Expiring TLS Certs",
      value: summary ? String(summary.expiring_certs_count) : "—",
      sub: "≤ 14 days remaining",
      icon: Lock,
      accent:
        summary && summary.expiring_certs_count > 0
          ? "text-rose-400 bg-rose-500/10 border-rose-500/20"
          : "text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
    },
  ];

  return (
    <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div
            key={card.label}
            className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 shadow-lg shadow-black/20 backdrop-blur"
          >
            <div className="flex items-start justify-between">
              <div>
                <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
                  {card.label}
                </p>
                <p className="mt-2 font-mono text-3xl font-semibold text-slate-50">
                  {loading && !summary ? "…" : card.value}
                </p>
                <p className="mt-1 text-xs text-slate-400">{card.sub}</p>
              </div>
              <div className={`rounded-lg border p-2.5 ${card.accent}`}>
                <Icon className="h-5 w-5" />
              </div>
            </div>
          </div>
        );
      })}
    </section>
  );
}
