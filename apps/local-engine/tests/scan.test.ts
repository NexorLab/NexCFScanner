import { describe, expect, it, vi } from "vitest";
import * as probeModule from "../src/probe";
import { runTlsScan } from "../src/scan";
import type { ProbeResult } from "../src/probe";

describe("runTlsScan", () => {
  it("returns an empty summary for no targets", async () => {
    const summary = await runTlsScan({
      targets: [],
    });

    expect(summary).toEqual({
      total: 0,
      completed: 0,
      successful: 0,
      failed: 0,
      cancelled: 0,
      pending: 0,
      results: [],
    });
  });

  it("rejects invalid concurrency", async () => {
    await expect(
      runTlsScan({
        targets: [],
        concurrency: 0,
      }),
    ).rejects.toThrow("Concurrency must be between 1 and 256");
  });

  it("rejects concurrency above 256", async () => {
    await expect(
      runTlsScan({
        targets: [],
        concurrency: 257,
      }),
    ).rejects.toThrow("Concurrency must be between 1 and 256");
  });

  it("emits every completed result through onResult", async () => {
    const emitted: ProbeResult[] = [];

    const summary = await runTlsScan({
      targets: [
        {
          ip: "invalid-ip",
          port: 443,
          servername: "cloudflare.com",
        },
      ],
      concurrency: 1,
      onResult: (result) => emitted.push(result),
    });

    expect(summary.completed).toBe(1);
    expect(emitted).toHaveLength(1);
    expect(emitted[0].status).toBe("invalid_input");
  });
});


  it("never exceeds the configured concurrency", async () => {
    let active = 0;
    let maxActive = 0;

    const targets = Array.from({ length: 12 }, (_, index) => ({
      ip: `104.17.45.${index + 1}`,
      port: 443,
      servername: "cloudflare.com",
    }));

    const summary = await runTlsScan({
      targets,
      concurrency: 3,

      probeFn: async (target) => {
        active++;
        maxActive = Math.max(maxActive, active);

        await new Promise((resolve) => setTimeout(resolve, 20));

        active--;

        return {
          ...target,
          status: "success" as const,
          tcpMs: 10,
          tlsMs: 20,
          totalMs: 30,
          tlsVersion: "TLSv1.3",
          authorized: true,
          error: null,
        };
      },
    });

    expect(maxActive).toBe(3);
    expect(summary.completed).toBe(12);
    expect(summary.successful).toBe(12);
    expect(summary.failed).toBe(0);
  });


  it("cancels active probes and leaves pending targets unstarted", async () => {
    const controller = new AbortController();

    let started = 0;
    let active = 0;

    const targets = Array.from({ length: 10 }, (_, index) => ({
      ip: `104.17.45.${index + 1}`,
      port: 443,
      servername: "cloudflare.com",
    }));

    const summaryPromise = runTlsScan({
      targets,
      concurrency: 3,
      signal: controller.signal,

      probeFn: async (target, signal) => {
        started++;
        active++;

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

          signal?.addEventListener("abort", finish, { once: true });
        });
      },
    });

    await new Promise((resolve) => setTimeout(resolve, 20));

    controller.abort();

    const summary = await summaryPromise;

    expect(started).toBe(3);
    expect(active).toBe(0);
    expect(summary.completed).toBe(3);
    expect(summary.cancelled).toBe(3);
    expect(summary.pending).toBe(7);
    expect(summary.successful).toBe(0);
  });

it("passes the scan AbortSignal to the default TLS probe", async () => {
  const controller = new AbortController();

  const probeSpy = vi.spyOn(probeModule, "probeTls")
    .mockImplementation(async (options) => ({
      ip: options.ip,
      port: options.port,
      servername: options.servername,
      status: "cancelled",
      tcpMs: null,
      tlsMs: null,
      totalMs: 0,
      tlsVersion: null,
      authorized: null,
      error: "Probe cancelled",
    }));

  try {
    await runTlsScan({
      targets: [
        {
          ip: "104.17.45.12",
          port: 443,
          servername: "cloudflare.com",
        },
      ],
      signal: controller.signal,
    });

    expect(probeSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        signal: controller.signal,
      }),
    );
  } finally {
    probeSpy.mockRestore();
  }
});
