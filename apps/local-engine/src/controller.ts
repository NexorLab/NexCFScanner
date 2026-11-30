import {
  runTlsScan,
  type ScanSummary,
} from "./scan.js";

import type {
  ProbeOptions,
  ProbeResult,
} from "./probe.js";

export type ScanStatus =
  | "idle"
  | "running"
  | "pausing"
  | "paused"
  | "completed"
  | "cancelled";

export interface ScanControllerOptions {
  targets: ProbeOptions[];
  concurrency?: number;
  probeFn?: (
    target: ProbeOptions,
    signal?: AbortSignal,
  ) => Promise<ProbeResult>;
  onResult?: (result: ProbeResult) => void;
  onChange?: (snapshot: ScanSnapshot) => void;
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

export class ScanController {
  private readonly options: ScanControllerOptions;
  private readonly abortController = new AbortController();

  private status: ScanStatus = "idle";
  private active = 0;

  private completed = 0;
  private successful = 0;
  private failed = 0;
  private cancelled = 0;

  private runPromise: Promise<ScanSummary> | null = null;

  private waiters: Array<(allowed: boolean) => void> = [];

  constructor(options: ScanControllerOptions) {
    this.options = options;
  }

  getSnapshot(): ScanSnapshot {
    const total = this.options.targets.length;

    return {
      status: this.status,
      total,
      completed: this.completed,
      successful: this.successful,
      failed: this.failed,
      cancelled: this.cancelled,
      pending: Math.max(0, total - this.completed - this.active),
      active: this.active,
    };
  }

  private notifyChange(): void {
    try {
      this.options.onChange?.(this.getSnapshot());
    } catch {
      // UI notification errors must not interrupt scanning.
    }
  }

  private waitForTask(): Promise<boolean> {
    if (this.abortController.signal.aborted) {
      return Promise.resolve(false);
    }

    if (this.status === "paused" || this.status === "pausing") {
      return new Promise((resolve) => {
        this.waiters.push(resolve);
      });
    }

    return Promise.resolve(this.status === "running");
  }

  private releaseWaiters(allowed: boolean): void {
    const waiters = this.waiters.splice(0);

    for (const resolve of waiters) {
      resolve(allowed);
    }
  }

  private onProbeStart(): void {
    this.active++;
    this.notifyChange();
  }

  private onProbeFinish(): void {
    this.active = Math.max(0, this.active - 1);

    if (this.status === "pausing" && this.active === 0) {
      this.status = "paused";
    }

    this.notifyChange();
  }

  private onProbeResult(result: ProbeResult): void {
    this.completed++;

    if (result.status === "success") {
      this.successful++;
    } else if (result.status === "cancelled") {
      this.cancelled++;
    } else {
      this.failed++;
    }

    try {
      this.options.onResult?.(result);
    } catch {
      // UI callback errors must not interrupt scanning.
    }

    this.notifyChange();
  }

  start(): Promise<ScanSummary> {
    if (this.runPromise) {
      return this.runPromise;
    }

    if (this.status === "idle") {
      this.status = "running";
      this.notifyChange();
    }

    this.runPromise = runTlsScan({
      targets: this.options.targets,
      concurrency: this.options.concurrency,
      probeFn: this.options.probeFn,
      signal: this.abortController.signal,
      waitForTask: () => this.waitForTask(),
      onProbeStart: () => this.onProbeStart(),
      onProbeFinish: () => this.onProbeFinish(),
      onResult: (result) => this.onProbeResult(result),
    }).then((summary) => {
      this.status = this.abortController.signal.aborted
        ? "cancelled"
        : "completed";

      this.notifyChange();

      return summary;
    });

    return this.runPromise;
  }

  pause(): void {
    if (this.status !== "running") {
      return;
    }

    this.status = this.active === 0 ? "paused" : "pausing";

    this.notifyChange();
  }

  resume(): void {
    if (this.status !== "paused" && this.status !== "pausing") {
      return;
    }

    this.status = "running";
    this.releaseWaiters(true);

    this.notifyChange();
  }

  cancel(): void {
    if (this.status === "completed" || this.status === "cancelled") {
      return;
    }

    this.status = "cancelled";

    this.abortController.abort();
    this.releaseWaiters(false);

    this.notifyChange();
  }
}
