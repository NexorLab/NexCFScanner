export type ProbeStatus =
  | "success"
  | "tcp_failed"
  | "tls_failed"
  | "timeout"
  | "invalid_input"
  | "probe_error"
  | "cancelled";

export type ScanStatus =
  | "idle"
  | "running"
  | "pausing"
  | "paused"
  | "completed"
  | "cancelled";

export interface ScanTarget {
  ip: string;
  port: number;
  servername: string;
}

export interface ProbeResult extends ScanTarget {
  countryCode?: string | null;
  status: ProbeStatus;
  tcpMs: number | null;
  tlsMs: number | null;
  totalMs: number;
  tlsVersion: string | null;
  authorized: boolean | null;
  error: string | null;
}

export interface ScanSummary {
  total: number;
  completed: number;
  successful: number;
  failed: number;
  cancelled: number;
  pending: number;
  results: ProbeResult[];
}

export interface ScanSnapshot {
  status: ScanStatus;
  total: number;
  completed: number;
  successful: number;
  failed: number;
  cancelled: number;
  pending: number;
  active: number;
}
