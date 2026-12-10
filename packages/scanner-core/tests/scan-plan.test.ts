import { describe, expect, it } from "vitest";

import { createScanPlan } from "../src";

describe("createScanPlan", () => {
  it("creates one target for each IP and port combination", () => {
    const plan = createScanPlan({
      ips: ["192.0.2.1", "192.0.2.2"],
      ports: [443, 80],
      servername: "cloudflare.com",
    });

    expect(plan.totalIps).toBe(2);
    expect(plan.totalTargets).toBe(4);
    expect(plan.ports).toEqual([443, 80]);

    expect(plan.targets).toEqual([
      {
        ip: "192.0.2.1",
        port: 443,
        servername: "cloudflare.com",
      },
      {
        ip: "192.0.2.1",
        port: 80,
        servername: "cloudflare.com",
      },
      {
        ip: "192.0.2.2",
        port: 443,
        servername: "cloudflare.com",
      },
      {
        ip: "192.0.2.2",
        port: 80,
        servername: "cloudflare.com",
      },
    ]);
  });

  it("removes duplicate IPs and ports", () => {
    const plan = createScanPlan({
      ips: [
        "192.0.2.1",
        "192.0.2.1",
        "192.0.2.2",
      ],
      ports: [443, 80, 443],
      servername: "cloudflare.com",
    });

    expect(plan.totalIps).toBe(2);
    expect(plan.totalTargets).toBe(4);
    expect(plan.ports).toEqual([443, 80]);
    expect(plan.stats.duplicateIpCount).toBe(1);
  });

  it("detects duplicate IPv6 addresses after normalization", () => {
    const plan = createScanPlan({
      ips: [
        "2001:DB8::1",
        "2001:db8:0:0:0:0:0:1",
      ],
      ports: [443],
      servername: "cloudflare.com",
    });

    expect(plan.totalIps).toBe(1);
    expect(plan.stats.duplicateIpCount).toBe(1);
    expect(plan.targets[0]?.ip).toBe(
      "2001:db8:0:0:0:0:0:1",
    );
  });

  it("removes invalid IP addresses and counts them", () => {
    const plan = createScanPlan({
      ips: [
        "192.0.2.1",
        "invalid",
        "256.0.0.1",
        "192.0.2.2",
      ],
      ports: [443],
      servername: "cloudflare.com",
    });

    expect(plan.totalIps).toBe(2);
    expect(plan.stats.inputIpCount).toBe(4);
    expect(plan.stats.invalidIpCount).toBe(2);
    expect(plan.stats.uniqueIpCount).toBe(2);
  });

  it("applies the include ranges filter", () => {
    const plan = createScanPlan({
      ips: [
        "192.0.2.10",
        "192.0.2.20",
        "192.0.3.10",
      ],
      ports: [443],
      servername: "cloudflare.com",
      includeRanges: ["192.0.2.0/24"],
    });

    expect(plan.targets.map((target) => target.ip)).toEqual([
      "192.0.2.10",
      "192.0.2.20",
    ]);

    expect(plan.stats.notIncludedCount).toBe(1);
  });

  it("applies the exclude ranges filter", () => {
    const plan = createScanPlan({
      ips: [
        "192.0.2.10",
        "192.0.2.130",
        "192.0.2.200",
      ],
      ports: [443],
      servername: "cloudflare.com",
      excludeRanges: ["192.0.2.128/25"],
    });

    expect(plan.targets.map((target) => target.ip)).toEqual([
      "192.0.2.10",
    ]);

    expect(plan.stats.excludedIpCount).toBe(2);
  });

  it("applies include and exclude filters together", () => {
    const plan = createScanPlan({
      ips: [
        "192.0.2.10",
        "192.0.2.100",
        "192.0.2.200",
        "192.0.3.10",
      ],
      ports: [443],
      servername: "cloudflare.com",
      includeRanges: ["192.0.2.0/24"],
      excludeRanges: ["192.0.2.128/25"],
    });

    expect(plan.targets.map((target) => target.ip)).toEqual([
      "192.0.2.10",
      "192.0.2.100",
    ]);

    expect(plan.stats.notIncludedCount).toBe(1);
    expect(plan.stats.excludedIpCount).toBe(1);
    expect(plan.stats.selectedIpCount).toBe(2);
  });

  it("supports IPv6 include and exclude ranges", () => {
    const plan = createScanPlan({
      ips: [
        "2001:db8::1",
        "2001:db8:1::1",
        "2001:db9::1",
      ],
      ports: [443],
      servername: "cloudflare.com",
      includeRanges: ["2001:db8::/32"],
      excludeRanges: ["2001:db8:1::/48"],
    });

    expect(plan.targets.map((target) => target.ip)).toEqual([
      "2001:db8:0:0:0:0:0:1",
    ]);
  });

  it("applies the regular expression to normalized IPs", () => {
    const plan = createScanPlan({
      ips: [
        "192.0.2.10",
        "192.0.3.10",
        "2001:db8::1",
      ],
      ports: [443],
      servername: "cloudflare.com",
      ipRegex: "^192\\.0\\.2\\.",
    });

    expect(plan.targets.map((target) => target.ip)).toEqual([
      "192.0.2.10",
    ]);

    expect(plan.stats.regexMismatchCount).toBe(2);
  });

  it("applies the maximum IP limit after filtering", () => {
    const plan = createScanPlan({
      ips: [
        "192.0.2.1",
        "192.0.2.2",
        "192.0.2.3",
        "192.0.3.1",
      ],
      ports: [443, 80],
      servername: "cloudflare.com",
      includeRanges: ["192.0.2.0/24"],
      maxIps: 2,
    });

    expect(plan.totalIps).toBe(2);
    expect(plan.totalTargets).toBe(4);
    expect(plan.stats.notIncludedCount).toBe(1);
    expect(plan.stats.limitExceededCount).toBe(1);
  });

  it("trims the SNI servername", () => {
    const plan = createScanPlan({
      ips: ["192.0.2.1"],
      ports: [443],
      servername: " cloudflare.com ",
    });

    expect(plan.targets[0]?.servername).toBe("cloudflare.com");
  });

  it("rejects an empty servername", () => {
    expect(() =>
      createScanPlan({
        ips: ["192.0.2.1"],
        ports: [443],
        servername: " ",
      }),
    ).toThrow("SNI servername is required");
  });

  it("rejects an empty port list", () => {
    expect(() =>
      createScanPlan({
        ips: ["192.0.2.1"],
        ports: [],
        servername: "cloudflare.com",
      }),
    ).toThrow("At least one port is required");
  });

  it("rejects invalid ports", () => {
    for (const port of [0, -1, 65536, 1.5]) {
      expect(() =>
        createScanPlan({
          ips: ["192.0.2.1"],
          ports: [port],
          servername: "cloudflare.com",
        }),
      ).toThrow(`Invalid port: ${port}`);
    }
  });

  it("rejects invalid include and exclude ranges", () => {
    expect(() =>
      createScanPlan({
        ips: ["192.0.2.1"],
        ports: [443],
        servername: "cloudflare.com",
        includeRanges: ["invalid-range"],
      }),
    ).toThrow("includeRanges[0] is not a valid IP range");

    expect(() =>
      createScanPlan({
        ips: ["192.0.2.1"],
        ports: [443],
        servername: "cloudflare.com",
        excludeRanges: ["192.0.2.0/99"],
      }),
    ).toThrow("excludeRanges[0] is not a valid IP range");
  });

  it("rejects an invalid regular expression", () => {
    expect(() =>
      createScanPlan({
        ips: ["192.0.2.1"],
        ports: [443],
        servername: "cloudflare.com",
        ipRegex: "[",
      }),
    ).toThrow("Invalid IP regular expression");
  });

  it("rejects an invalid maximum IP count", () => {
    for (const maxIps of [0, -1, 1.5]) {
      expect(() =>
        createScanPlan({
          ips: ["192.0.2.1"],
          ports: [443],
          servername: "cloudflare.com",
          maxIps,
        }),
      ).toThrow("Maximum IP count must be a positive integer");
    }
  });

  it("returns an empty plan when no IPs are supplied", () => {
    const plan = createScanPlan({
      ips: [],
      ports: [443],
      servername: "cloudflare.com",
    });

    expect(plan.totalIps).toBe(0);
    expect(plan.totalTargets).toBe(0);
    expect(plan.targets).toEqual([]);
  });

  it("samples IPv4 addresses from a manual CIDR", () => {
    const plan = createScanPlan({
      ips: ["192.0.2.0/29"],
      ports: [443],
      servername: "cloudflare.com",
      maxIps: 4,
    });

    expect(plan.totalIps).toBe(4);
    expect(new Set(plan.targets.map((target) => target.ip)).size).toBe(4);
    expect(
      plan.targets.every((target) => /^192\.0\.2\.\d+$/.test(target.ip)),
    ).toBe(true);
  });

  it("samples IPv6 addresses from a large manual CIDR", () => {
    const plan = createScanPlan({
      ips: ["2606:4700::/32"],
      ports: [443],
      servername: "cloudflare.com",
      maxIps: 8,
    });

    expect(plan.totalIps).toBe(8);
    expect(new Set(plan.targets.map((target) => target.ip)).size).toBe(8);
    expect(
      plan.targets.every((target) => target.ip.startsWith("2606:4700:")),
    ).toBe(true);
  });

  it("combines individual IPs and CIDR ranges within the maximum limit", () => {
    const plan = createScanPlan({
      ips: [
        "192.0.2.1",
        "192.0.2.0/29",
      ],
      ports: [443],
      servername: "cloudflare.com",
      maxIps: 4,
    });

    expect(plan.totalIps).toBe(4);
    expect(plan.targets[0]?.ip).toBe("192.0.2.1");
    expect(new Set(plan.targets.map((target) => target.ip)).size).toBe(4);
  });

  it("applies include and exclude filters to sampled CIDR addresses", () => {
    const plan = createScanPlan({
      ips: ["192.0.2.0/29"],
      ports: [443],
      servername: "cloudflare.com",
      maxIps: 100,
      includeRanges: ["192.0.2.0/29"],
      excludeRanges: ["192.0.2.0/30"],
    });

    expect(plan.totalIps).toBe(4);
    expect(plan.stats.excludedIpCount).toBe(4);
    expect(
      plan.targets.every((target) =>
        ["192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7"].includes(target.ip),
      ),
    ).toBe(true);
  });

  it("limits manual CIDR sampling to 100 IPs by default", () => {
    const plan = createScanPlan({
      ips: ["192.0.2.0/24"],
      ports: [443],
      servername: "cloudflare.com",
    });

    expect(plan.totalIps).toBe(100);
    expect(plan.totalTargets).toBe(100);
  });

  it("counts invalid manual CIDR entries", () => {
    const plan = createScanPlan({
      ips: ["2606:4700::/129"],
      ports: [443],
      servername: "cloudflare.com",
    });

    expect(plan.totalIps).toBe(0);
    expect(plan.stats.invalidIpCount).toBe(1);
  });

  it("rejects overlapping manual CIDR ranges", () => {
    expect(() =>
      createScanPlan({
        ips: [
          "192.0.2.0/24",
          "192.0.2.0/25",
        ],
        ports: [443],
        servername: "cloudflare.com",
      }),
    ).toThrow("Manual IP ranges overlap");
  });
});
