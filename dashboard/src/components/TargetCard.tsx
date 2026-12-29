import { Clock, Loader2, Radar, ShieldCheck, ShieldAlert, Trash2 } from "lucide-react";
import type { Scan, Target } from "../types";

interface TargetCardProps {
  target: Target;
  latestScan?: Scan;
  scanning: boolean;
  onScanNow: (targetId: string) => void;
  onDelete: (targetId: string) => void;
}

function formatTimestamp(iso?: string): string {
  if (!iso) return "Never scanned";
  const dt = new Date(iso);
  return dt.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function TargetCard({
  target,
  latestScan,
  scanning,
  onScanNow,
  onDelete,
}: TargetCardProps) {
  const openPorts = latestScan?.open_ports ?? [];
  const tlsDays = latestScan?.tls_days_remaining ?? null;

  const tlsBadgeClass =
    tlsDays === null
      ? "border-slate-700/80 bg-slate-800/70 text-slate-400"
      : tlsDays <= 7
        ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
        : tlsDays <= 14
          ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
          : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";

  return (
    <div className="flex flex-col justify-between rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 shadow-lg shadow-black/20 transition-colors hover:border-slate-700">
      <div>
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span
                className={`h-2.5 w-2.5 rounded-full ${
                  !target.enabled
                    ? "bg-slate-600"
                    : latestScan?.status === "ERROR"
                      ? "bg-rose-500"
                      : latestScan?.status === "OK"
                        ? "bg-emerald-400"
                        : "bg-amber-400"
                }`}
              />
              <h3 className="text-base font-semibold text-slate-100">{target.name}</h3>
            </div>
            <p className="mt-1 font-mono text-xs text-cyan-300">{target.host}</p>
            <p className="mt-0.5 font-mono text-[11px] text-slate-500">
              ports: {target.port_range}
            </p>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => onScanNow(target.id)}
              disabled={scanning}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 transition hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {scanning ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Radar className="h-3.5 w-3.5" />
              )}
              {scanning ? "Scanning..." : "Scan Now"}
            </button>
            <button
              type="button"
              onClick={() => onDelete(target.id)}
              title="Delete target"
              className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-400 transition hover:border-rose-500/40 hover:text-rose-400"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <div className="mt-4">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Latest Open Ports ({openPorts.length})
          </p>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {openPorts.length === 0 ? (
              <span className="rounded-md border border-slate-800 bg-slate-950/70 px-2.5 py-1 font-mono text-xs text-slate-500">
                {latestScan ? "No open ports detected" : "Awaiting first scan"}
              </span>
            ) : (
              openPorts.map((p) => (
                <span
                  key={p.id}
                  title={p.service_version ?? p.service_name ?? undefined}
                  className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 font-mono text-xs text-emerald-200"
                >
                  <span className="font-semibold">
                    {p.port}/{p.protocol}
                  </span>
                  {p.service_name && (
                    <span className="text-emerald-300/80">· {p.service_name}</span>
                  )}
                </span>
              ))
            )}
          </div>
        </div>
      </div>

      <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3 text-xs">
        <div className="inline-flex items-center gap-1.5 text-slate-400">
          <Clock className="h-3.5 w-3.5 text-slate-500" />
          <span>{formatTimestamp(latestScan?.scanned_at)}</span>
        </div>

        <div className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] ${tlsBadgeClass}`}>
          {tlsDays !== null && tlsDays <= 14 ? (
            <ShieldAlert className="h-3 w-3" />
          ) : (
            <ShieldCheck className="h-3 w-3" />
          )}
          <span>
            {tlsDays !== null
              ? `TLS: ${tlsDays}d left`
              : target.tls_check_port
                ? `TLS :${target.tls_check_port} N/A`
                : "TLS: N/A"}
          </span>
        </div>
      </div>
    </div>
  );
}
