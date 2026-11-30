import { describe, expect, it } from "vitest";

import {
  createProviderScanPlan,
} from "../src";

const deterministicRandom = () => 0;

describe("createProviderScanPlan", () => {
  it("creates a Cloudflare scan plan without manual IP input", () => {
    const plan = createProviderScanPlan({
      providerId: "cloudflare",
      count: 30,
      family: 4,
      ports: [443],
      servername: "cloudflare.com",
      random: deterministicRandom,
    });

    expect(plan.provider.id).toBe("cloudflare");
    expect(plan.provider.name).toBe("Cloudflare");
    expect(plan.provider.requestedIpCount).toBe(30);
    expect(plan.provider.sampledIpCount).toBe(30);
    expect(plan.provider.selectedIpCount).toBe(30);

    expect(plan.totalIps).toBe(30);
    expect(plan.totalTargets).toBe(30);
  });

  it("creates independent targets for every IP and port", () => {
    const plan = createProviderScanPlan({
      providerId: "cloudflare",
      count: 20,
      family: 4,
      ports: [443, 2053, 8443],
      servername: "cloudflare.com",
      random: deterministicRandom,
    });

    expect(plan.totalIps).toBe(20);
    expect(plan.totalTargets).toBe(60);

    const uniqueIps = new Set(
      plan.targets.map((target) => target.ip),
    );

    expect(uniqueIps.size).toBe(20);

    const uniqueTasks = new Set(
      plan.targets.map(
        (target) => `${target.ip}:${target.port}`,
      ),
    );

    expect(uniqueTasks.size).toBe(60);
  });

  it("preserves provider metadata on every target", () => {
    const plan = createProviderScanPlan({
      providerId: "cloudflare",
      count: 15,
      family: 4,
      ports: [443],
      servername: "cloudflare.com",
      random: deterministicRandom,
    });

    for (const target of plan.targets) {
      expect(target.providerId).toBe("cloudflare");
      expect(target.providerName).toBe("Cloudflare");
      expect(target.ipVersion).toBe(4);
      expect(target.sourceRange).toBeDefined();
      expect(target.ip).toBeTruthy();
      expect(target.port).toBe(443);
      expect(target.servername).toBe("cloudflare.com");
    }
  });

  it("supports IPv6-only provider plans", () => {
    const plan = createProviderScanPlan({
      providerId: "cloudflare",
      count: 14,
      family: 6,
      ports: [443],
      servername: "cloudflare.com",
      random: deterministicRandom,
    });

    expect(plan.totalIps).toBe(14);
    expect(plan.provider.family).toBe(6);

    expect(
      plan.targets.every((target) => target.ipVersion === 6),
    ).toBe(true);

    expect(plan.provider.distribution).toHaveLength(7);
  });

  it("supports combined IPv4 and IPv6 plans", () => {
    const plan = createProviderScanPlan({
      providerId: "cloudflare",
      count: 22,
      family: "both",
      ports: [443],
      servername: "cloudflare.com",
      random: deterministicRandom,
    });

    expect(plan.totalIps).toBe(22);
    expect(plan.provider.family).toBe("both");

    const ipv4Count = plan.targets.filter(
      (target) => target.ipVersion === 4,
    ).length;

    const ipv6Count = plan.targets.filter(
      (target) => target.ipVersion === 6,
    ).length;

    expect(ipv4Count).toBe(15);
    expect(ipv6Count).toBe(7);
  });

  it("applies include and exclude filters to sampled addresses", () => {
    const plan = createProviderScanPlan({
      providerId: "cloudflare",
      count: 15,
      family: 4,
      ports: [443],
      servername: "cloudflare.com",
      includeRanges: ["173.245.48.0/20"],
      excludeRanges: ["173.245.48.0/32"],
      random: deterministicRandom,
    });

    expect(plan.totalIps).toBe(0);
    expect(plan.totalTargets).toBe(0);
    expect(plan.provider.sampledIpCount).toBe(15);
    expect(plan.provider.selectedIpCount).toBe(0);
    expect(plan.stats.excludedIpCount).toBe(1);
  });

  it("reports truncated selection when filters remove sampled IPs", () => {
    const plan = createProviderScanPlan({
      providerId: "cloudflare",
      count: 15,
      family: 4,
      ports: [443],
      servername: "cloudflare.com",
      includeRanges: ["173.245.48.0/20"],
      random: deterministicRandom,
    });

    expect(plan.provider.sampledIpCount).toBe(15);
    expect(plan.provider.selectedIpCount).toBe(1);
    expect(plan.provider.truncated).toBe(true);
    expect(plan.totalIps).toBe(1);
  });

  it("rejects providers without verified automatic Edge ranges", () => {
    expect(() =>
      createProviderScanPlan({
        providerId: "fastly",
        count: 20,
        family: 4,
        ports: [443],
        servername: "example.com",
      }),
    ).toThrow(
      "Provider fastly does not have verified automatic Edge ranges",
    );
  });
});
