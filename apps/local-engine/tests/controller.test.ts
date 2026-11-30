import { describe, expect, it } from "vitest";
import { ScanController } from "../src/controller";
import type { ProbeOptions, ProbeResult } from "../src/probe";

function createTargets(count: number): ProbeOptions[] {
  return Array.from({ length: count }, (_, index) => ({
    ip: `104.17.45.${index + 1}`,
    port: 443,
    servername: "cloudflare.com",
  }));
}

function createSuccessResult(target: ProbeOptions): ProbeResult {
  return {
    ...target,
    status: "success",
    tcpMs: 10,
    tlsMs: 20,
    totalMs: 30,
    tlsVersion: "TLSv1.3",
    authorized: true,
    error: null,
  };
}

function deferred<T = void>() {
  let resolve!: (value: T) => void;

  const promise = new Promise<T>((resolvePromise) => {
    resolve = resolvePromise;
  });

  return { promise, resolve };
}

describe("ScanController", () => {
  it("starts and completes all targets", async () => {
    const controller = new ScanController({
      targets: createTargets(5),
      concurrency: 2,
      probeFn: async (target) => createSuccessResult(target),
    });

    const summary = await controller.start();
    const snapshot = controller.getSnapshot();

    expect(summary.completed).toBe(5);
    expect(summary.successful).toBe(5);
    expect(summary.failed).toBe(0);

    expect(snapshot.status).toBe("completed");
    expect(snapshot.completed).toBe(5);
    expect(snapshot.pending).toBe(0);
    expect(snapshot.active).toBe(0);
  });

  it("does not start new probes while paused", async () => {
    const firstProbe = deferred<void>();
    const started = deferred<void>();

    let startCount = 0;

    const controller = new ScanController({
      targets: createTargets(4),
      concurrency: 1,

      probeFn: async (target) => {
        startCount++;

        if (startCount === 1) {
          started.resolve();
          await firstProbe.promise;
        }

        return createSuccessResult(target);
      },
    });

    const runPromise = controller.start();

    await started.promise;

    controller.pause();

    expect(controller.getSnapshot().status).toBe("pausing");

    firstProbe.resolve();

    await Promise.resolve();
    await Promise.resolve();

    expect(startCount).toBe(1);
    expect(controller.getSnapshot().status).toBe("paused");
    expect(controller.getSnapshot().active).toBe(0);

    controller.resume();

    const summary = await runPromise;

    expect(summary.completed).toBe(4);
    expect(summary.successful).toBe(4);
    expect(startCount).toBe(4);
    expect(controller.getSnapshot().status).toBe("completed");
  });

  it("resumes pending targets after pause", async () => {
    const firstProbe = deferred<void>();
    const started = deferred<void>();

    let startCount = 0;

    const controller = new ScanController({
      targets: createTargets(3),
      concurrency: 1,

      probeFn: async (target) => {
        startCount++;

        if (startCount === 1) {
          started.resolve();
          await firstProbe.promise;
        }

        return createSuccessResult(target);
      },
    });

    const runPromise = controller.start();

    await started.promise;

    controller.pause();
    firstProbe.resolve();

    await new Promise((resolve) => setTimeout(resolve, 10));

    expect(controller.getSnapshot().status).toBe("paused");
    expect(startCount).toBe(1);

    controller.resume();

    const summary = await runPromise;

    expect(summary.completed).toBe(3);
    expect(startCount).toBe(3);
  });

  it("cancels active probes and does not start pending targets", async () => {
    const started = deferred<void>();

    let startCount = 0;
    let active = 0;

    const controller = new ScanController({
      targets: createTargets(8),
      concurrency: 2,

      probeFn: async (target, signal) => {
        startCount++;
        active++;

        if (startCount === 2) {
          started.resolve();
        }

        return new Promise<ProbeResult>((resolve) => {
          const finish = () => {
            active--;

            resolve({
              ...target,
              status: "cancelled",
              tcpMs: null,
              tlsMs: null,
              totalMs: 10,
              tlsVersion: null,
              authorized: null,
              error: "Probe cancelled",
            });
          };

          if (signal?.aborted) {
            finish();
            return;
          }

          signal?.addEventListener("abort", finish, { once: true });
        });
      },
    });

    const runPromise = controller.start();

    await started.promise;

    controller.cancel();

    const summary = await runPromise;

    expect(startCount).toBe(2);
    expect(active).toBe(0);
    expect(summary.completed).toBe(2);
    expect(summary.cancelled).toBe(2);
    expect(summary.pending).toBe(6);
    expect(controller.getSnapshot().status).toBe("cancelled");
  });

  it("reports live progress through onChange", async () => {
    const snapshots: Array<{
      status: string;
      completed: number;
      successful: number;
    }> = [];

    const controller = new ScanController({
      targets: createTargets(3),
      concurrency: 1,

      probeFn: async (target) => createSuccessResult(target),

      onChange: (snapshot) => {
        snapshots.push({
          status: snapshot.status,
          completed: snapshot.completed,
          successful: snapshot.successful,
        });
      },
    });

    await controller.start();

    expect(snapshots.some((item) => item.status === "running")).toBe(true);
    expect(snapshots.some((item) => item.completed > 0)).toBe(true);

    const finalSnapshot = snapshots[snapshots.length - 1];

    expect(finalSnapshot.status).toBe("completed");
    expect(finalSnapshot.completed).toBe(3);
    expect(finalSnapshot.successful).toBe(3);
  });
});
