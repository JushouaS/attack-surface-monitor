import { Fragment, useState } from "react";
import { ChevronDown, ChevronRight, Filter } from "lucide-react";
import type { DriftEvent, DriftEventType, Severity, Target } from "../types";

interface DriftTableProps {
  events: DriftEvent[];
  targetsById: Record<string, Target>;
  eventTypeFilter: DriftEventType | "";
  severityFilter: Severity | "";
  onEventTypeChange: (value: DriftEventType | "") => void;
  onSeverityChange: (value: Severity | "") => void;
}

const EVENT_TYPES: Array<{ value: DriftEventType | ""; label: string }> = [
  { value: "", label: "All Event Types" },
  { value: "PORT_OPENED", label: "PORT_OPENED" },
  { value: "PORT_CLOSED", label: "PORT_CLOSED" },
  { value: "VERSION_CHANGED", label: "VERSION_CHANGED" },
  { value: "TLS_EXPIRING", label: "TLS_EXPIRING" },
];

const SEVERITIES: Array<{ value: Severity | ""; label: string }> = [
  { value: "", label: "All Severities" },
  { value: "HIGH", label: "HIGH" },
  { value: "MEDIUM", label: "MEDIUM" },
  { value: "LOW", label: "LOW" },
];

function severityBadge(severity: Severity): string {
  switch (severity) {
    case "HIGH":
      return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    case "MEDIUM":
      return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    case "LOW":
      return "border-sky-500/40 bg-sky-500/15 text-sky-300";
  }
}

function eventTypeBadge(eventType: DriftEventType): string {
  switch (eventType) {
    case "PORT_OPENED":
      return "border-rose-500/30 bg-rose-950/60 text-rose-200";
    case "PORT_CLOSED":
      return "border-slate-700 bg-slate-800/80 text-slate-300";
    case "VERSION_CHANGED":
      return "border-amber-500/30 bg-amber-950/60 text-amber-200";
    case "TLS_EXPIRING":
      return "border-purple-500/30 bg-purple-950/60 text-purple-200";
  }
}

export function DriftTable({
  events,
  targetsById,
  eventTypeFilter,
  severityFilter,
  onEventTypeChange,
  onSeverityChange,
}: DriftTableProps) {
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <section className="rounded-xl border border-slate-800/90 bg-slate-900/70 shadow-lg shadow-black/20">
      <div className="flex flex-col gap-3 border-b border-slate-800/80 p-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-100">Drift Event Timeline</h2>
          <p className="text-xs text-slate-400">
            Click any row to inspect raw JSON metadata and fingerprint details
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-1.5 text-xs text-slate-400">
            <Filter className="h-3.5 w-3.5" />
          </div>
          <select
            aria-label="Filter by event type"
            value={eventTypeFilter}
            onChange={(e) => onEventTypeChange(e.target.value as DriftEventType | "")}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            {EVENT_TYPES.map((opt) => (
              <option key={opt.label} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => onSeverityChange(e.target.value as Severity | "")}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            {SEVERITIES.map((opt) => (
              <option key={opt.label} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-slate-800/80 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
              <th className="w-8 px-4 py-3" />
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Event Type</th>
              <th className="px-4 py-3">Target</th>
              <th className="px-4 py-3">Summary</th>
              <th className="px-4 py-3">Detected</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {events.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-6 py-10 text-center text-sm text-slate-400">
                  No drift events match the current filters.
                </td>
              </tr>
            ) : (
              events.map((ev) => {
                const isExpanded = !!expandedIds[ev.id];
                const target = targetsById[ev.target_id];
                return (
                  <Fragment key={ev.id}>
                    <tr
                      onClick={() => toggleExpand(ev.id)}
                      className="cursor-pointer transition-colors hover:bg-slate-800/40"
                    >
                      <td className="px-4 py-3 text-slate-400">
                        {isExpanded ? (
                          <ChevronDown className="h-4 w-4" />
                        ) : (
                          <ChevronRight className="h-4 w-4" />
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${severityBadge(
                            ev.severity
                          )}`}
                        >
                          {ev.severity}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[11px] ${eventTypeBadge(
                            ev.event_type
                          )}`}
                        >
                          {ev.event_type}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-cyan-300">
                        {target ? target.name : ev.target_id.slice(0, 8)}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-200">{ev.summary}</td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-400">
                        {new Date(ev.detected_at).toLocaleString()}
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr className="bg-slate-950/80">
                        <td colSpan={6} className="px-6 py-4">
                          <div className="flex items-center justify-between pb-2 text-[11px] uppercase tracking-wider text-slate-400">
                            <span>Event Details (JSONB)</span>
                            <span className="font-mono">
                              alerted: {ev.alerted ? "true" : "false"} · scan_id:{" "}
                              {ev.scan_id.slice(0, 8)}
                            </span>
                          </div>
                          <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900 p-3 font-mono text-xs text-cyan-200">
                            {JSON.stringify(ev.details, null, 2)}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
