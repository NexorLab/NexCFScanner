
import {
  probeTls,
  type ProbeOptions,
  type ProbeResult,
} from "./probe.js";

export interface ScanOptions {
  targets: ProbeOptions[];
  concurrency?: number;
  onResult?: (result: ProbeResult) => void;
  probeFn?: (
    target: ProbeOptions,
    signal?: AbortSignal,
  ) => Promise<ProbeResult>;
  signal?: AbortSignal;

  // Controller hooks
  waitForTask?: () => Promise<boolean>;
  onProbeStart?: () => void;
  onProbeFinish?: () => void;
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

function createErrorResult(
  target: ProbeOptions,
  error: unknown,
): ProbeResult {
  const message = error instanceof Error
    ? error.message
    : String(error);

  const isInvalidInput =
    message === "Invalid IP address" ||
    message === "Invalid port" ||
    message === "SNI servername is required" ||
    message === "Invalid timeout";

  return {
    ip: target.ip,
    port: target.port,
    servername: target.servername,
    status: isInvalidInput ? "invalid_input" : "probe_error",
    tcpMs: null,
    tlsMs: null,
    totalMs: 0,
    tlsVersion: null,
    authorized: null,
    error: message,
  };
}

export async function runTlsScan(
  options: ScanOptions,
): Promise<ScanSummary> {
  const {
    targets,
    concurrency = 10,
    onResult,
    probeFn,
    signal,
    waitForTask,
    onProbeStart,
    onProbeFinish,
  } = options;

  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 256) {
    throw new Error("Concurrency must be between 1 and 256");
  }

  const results: ProbeResult[] = [];
  let nextIndex = 0;

  function emitResult(result: ProbeResult): void {
    results.push(result);

    try {
      onResult?.(result);
    } catch {
      // UI callback errors must not interrupt scanning.
    }
  }

  function notify(callback?: () => void): void {
    try {
      callback?.();
    } catch {
      // Controller notification errors must not interrupt workers.
    }
  }

  async function worker(): Promise<void> {
    while (nextIndex < targets.length) {
      if (signal?.aborted) return;

      if (waitForTask) {
        const allowed = await waitForTask();

        if (!allowed || signal?.aborted) return;
      }

      if (nextIndex >= targets.length) return;

      const index = nextIndex++;
      const target = targets[index];

      notify(onProbeStart);

      let result: ProbeResult;

      try {
        result = probeFn
          ? await probeFn(target, signal)
          : await probeTls({
              ...target,
              signal: signal ?? target.signal,
            });
      } catch (error) {
        result = createErrorResult(target, error);
      } finally {
        notify(onProbeFinish);
      }

      emitResult(result);
    }
  }

  const workerCount = Math.min(concurrency, targets.length);

  await Promise.all(
    Array.from({ length: workerCount }, () => worker()),
  );

  const successful = results.filter(
    (result) => result.status === "success",
  ).length;

  const cancelled = results.filter(
    (result) => result.status === "cancelled",
  ).length;

  return {
    total: targets.length,
    completed: results.length,
    successful,
    failed: results.length - successful - cancelled,
    cancelled,
    pending: targets.length - results.length,
    results,
  };
}
