
import net from "node:net";
import tls from "node:tls";

export type ProbeStatus =
  | "success"
  | "tcp_failed"
  | "tls_failed"
  | "timeout"
  | "invalid_input"
  | "probe_error"
  | "cancelled";

export interface ProbeOptions {
  ip: string;
  port: number;
  servername: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface ProbeResult {
  ip: string;
  countryCode?: string | null;
  port: number;
  servername: string;
  status: ProbeStatus;
  tcpMs: number | null;
  tlsMs: number | null;
  totalMs: number;
  tlsVersion: string | null;
  authorized: boolean | null;
  error: string | null;
}

const elapsedMs = (start: bigint, end: bigint): number =>
  Number(end - start) / 1_000_000;

export function probeTls(options: ProbeOptions): Promise<ProbeResult> {
  const {
    ip,
    port,
    servername,
    timeoutMs = 7000,
    signal,
  } = options;

  if (!net.isIP(ip)) {
    throw new Error("Invalid IP address");
  }

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Invalid port");
  }

  if (!servername.trim()) {
    throw new Error("SNI servername is required");
  }

  if (!Number.isInteger(timeoutMs) || timeoutMs < 1) {
    throw new Error("Invalid timeout");
  }

  return new Promise((resolve) => {
    const started = process.hrtime.bigint();

    let tcpConnectedAt: bigint | null = null;
    let settled = false;
    let tlsSocket: tls.TLSSocket | null = null;

    function finish(
      status: ProbeStatus,
      error: string | null = null,
    ): void {
      if (settled) return;
      settled = true;

      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);

      const completedAt = process.hrtime.bigint();

      const tcpMs = tcpConnectedAt === null
        ? null
        : elapsedMs(started, tcpConnectedAt);

      const totalMs = elapsedMs(started, completedAt);

      const result: ProbeResult = {
        ip,
        port,
        servername,
        status,
        tcpMs,
        tlsMs: tcpMs === null || status !== "success"
          ? null
          : totalMs - tcpMs,
        totalMs,
        tlsVersion: status === "success"
          ? tlsSocket?.getProtocol() ?? null
          : null,
        authorized: status === "success"
          ? tlsSocket?.authorized ?? null
          : null,
        error,
      };

      if (tlsSocket && !tlsSocket.destroyed) {
        tlsSocket.destroy();
      }

      resolve(result);
    }

    function onAbort(): void {
      finish("cancelled", "Probe cancelled");
    }

    const timer = setTimeout(() => {
      finish("timeout", "Connection timed out");
    }, timeoutMs);

    if (signal?.aborted) {
      onAbort();
      return;
    }

    signal?.addEventListener("abort", onAbort, { once: true });

    tlsSocket = tls.connect({
      host: ip,
      port,
      servername,
      rejectUnauthorized: true,
    });

    tlsSocket.once("connect", () => {
      if (settled) return;
      tcpConnectedAt = process.hrtime.bigint();
    });

    tlsSocket.once("secureConnect", () => {
      finish("success");
    });

    tlsSocket.once("error", (error: NodeJS.ErrnoException) => {
      finish(
        tcpConnectedAt === null ? "tcp_failed" : "tls_failed",
        error.code ?? error.message,
      );
    });
  });
}
