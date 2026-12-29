export type ScanStatus = "OK" | "ERROR";
export type Protocol = "tcp" | "udp";
export type DriftEventType =
  | "PORT_OPENED"
  | "PORT_CLOSED"
  | "VERSION_CHANGED"
  | "TLS_EXPIRING";
export type Severity = "HIGH" | "MEDIUM" | "LOW";

export interface HealthResponse {
  status: string;
  database: string;
  nmap_version: string | null;
}

export interface Target {
  id: string;
  name: string;
  host: string;
  port_range: string;
  enabled: boolean;
  tls_check_port: number | null;
  created_at: string;
}

export interface TargetCreatePayload {
  name: string;
  host: string;
  port_range: string;
  enabled: boolean;
  tls_check_port: number | null;
}

export interface OpenPort {
  id: string;
  scan_id: string;
  target_id: string;
  port: number;
  protocol: Protocol;
  service_name: string | null;
  service_version: string | null;
  fingerprint: string;
}

export interface Scan {
  id: string;
  target_id: string;
  status: ScanStatus;
  open_ports_count: number;
  tls_days_remaining: number | null;
  raw_summary: Record<string, unknown>;
  scanned_at: string;
  open_ports: OpenPort[];
}

export interface DriftEvent {
  id: string;
  target_id: string;
  scan_id: string;
  event_type: DriftEventType;
  severity: Severity;
  summary: string;
  details: Record<string, unknown>;
  alerted: boolean;
  detected_at: string;
}

export interface MetricsSummary {
  total_targets: number;
  enabled_targets: number;
  total_open_ports: number;
  drift_events_24h: number;
  expiring_certs_count: number;
}
