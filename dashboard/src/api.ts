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

const API_BASE = (import.meta.env.VITE_API_BASE_URL || "http://localhost:8000").replace(
  /\/$/,
  ""
);

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const data = (await response.json()) as { detail?: unknown };
      if (typeof data.detail === "string") {
        detail = data.detail;
      } else if (Array.isArray(data.detail) && data.detail.length > 0) {
        const first = data.detail[0] as { msg?: string; loc?: string[] };
        detail = first.msg ? `${(first.loc ?? []).slice(-1)[0] ?? "field"}: ${first.msg}` : detail;
      }
    } catch {
      // Ignore JSON parse failure on error responses
    }
    throw new Error(detail);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export const api = {
  getHealth: () => request<HealthResponse>("/health"),
  getSummary: () => request<MetricsSummary>("/api/metrics/summary"),
  getTargets: () => request<Target[]>("/api/targets"),
  createTarget: (payload: TargetCreatePayload) =>
    request<Target>("/api/targets", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteTarget: (id: string) =>
    request<void>(`/api/targets/${id}`, {
      method: "DELETE",
    }),
  scanTarget: (id: string) =>
    request<unknown>(`/api/targets/${id}/scan`, {
      method: "POST",
    }),
  runAllScans: () =>
    request<unknown>("/api/scans/run-all", {
      method: "POST",
    }),
  getScans: (targetId?: string) => {
    const params = new URLSearchParams({ limit: "200" });
    if (targetId) params.set("target_id", targetId);
    return request<Scan[]>(`/api/scans?${params.toString()}`);
  },
  getDriftEvents: (filters?: {
    eventType?: DriftEventType | "";
    severity?: Severity | "";
    targetId?: string;
  }) => {
    const params = new URLSearchParams({ limit: "200" });
    if (filters?.eventType) params.set("event_type", filters.eventType);
    if (filters?.severity) params.set("severity", filters.severity);
    if (filters?.targetId) params.set("target_id", filters.targetId);
    return request<DriftEvent[]>(`/api/drift-events?${params.toString()}`);
  },
};
