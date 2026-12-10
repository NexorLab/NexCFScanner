import { describe, expect, it } from "vitest";

import {
  isIpInCidr,
  parseIp,
  sampleIpRanges,
  sampleProviderIps,
} from "../src";

describe("Cloudflare IP sampling", () => {
  it("samples 50 unique IPv4 addresses", () => {
    const result = sampleProviderIps({
      providerId: "cloudflare",
      count: 50,
      family: 4,
      random: () => 0,
    });

    expect(result.selectedCount).toBe(50);
    expect(result.addresses).toHaveLength(50);
    expect(result.truncated).toBe(false);

    const uniqueIps = new Set(
      result.addresses.map((item) => item.ip),
    );

    expect(uniqueIps.size).toBe(50);

    for (const item of result.addresses) {
      expect(item.version).toBe(4);
      expect(item.providerId).toBe("cloudflare");
      expect(item.providerName).toBe("Cloudflare");
      expect(isIpInCidr(item.ip, item.sourceRange)).toBe(true);
    }
  });

  it("distributes IPv4 samples evenly across all 15 ranges", () => {
    const result = sampleProviderIps({
      providerId: "cloudflare",
      count: 50,
      family: 4,
      random: () => 0,
    });

    expect(result.distribution).toHaveLength(15);

    const counts = result.distribution.map(
      (item) => item.count,
    );

    expect(Math.max(...counts) - Math.min(...counts))
      .toBeLessThanOrEqual(1);

    expect(
      counts.reduce((sum, count) => sum + count, 0),
    ).toBe(50);
  });

  it("samples IPv6 addresses from all seven ranges", () => {
    const result = sampleProviderIps({
      providerId: "cloudflare",
      count: 14,
      family: 6,
      random: () => 0,
    });

    expect(result.selectedCount).toBe(14);
    expect(result.distribution).toHaveLength(7);

    for (const item of result.addresses) {
      const parsed = parseIp(item.ip);

      expect(parsed?.version).toBe(6);
      expect(isIpInCidr(item.ip, item.sourceRange)).toBe(true);
    }

    for (const item of result.distribution) {
      expect(item.count).toBe(2);
      expect(item.version).toBe(6);
    }
  });

  it("supports combined IPv4 and IPv6 sampling", () => {
    const result = sampleProviderIps({
      providerId: "cloudflare",
      count: 44,
      family: "both",
      random: () => 0,
    });

    expect(result.selectedCount).toBe(44);
    expect(result.distribution).toHaveLength(22);

    const ipv4Count = result.addresses.filter(
      (item) => item.version === 4,
    ).length;

    const ipv6Count = result.addresses.filter(
      (item) => item.version === 6,
    ).length;

    expect(ipv4Count).toBe(30);
    expect(ipv6Count).toBe(14);

    expect(ipv4Count + ipv6Count).toBe(44);
  });

  it("does not produce duplicate IPs across ranges", () => {
    const result = sampleProviderIps({
      providerId: "cloudflare",
      count: 1000,
      family: 4,
      random: () => 0,
    });

    const uniqueIps = new Set(
      result.addresses.map((item) => item.ip),
    );

    expect(uniqueIps.size).toBe(result.selectedCount);
  });

  it("returns reproducible results for a deterministic random source", () => {
    const first = sampleProviderIps({
      providerId: "cloudflare",
      count: 25,
      family: 4,
      random: () => 0,
    });

    const second = sampleProviderIps({
      providerId: "cloudflare",
      count: 25,
      family: 4,
      random: () => 0,
    });

    expect(first.addresses).toEqual(second.addresses);
    expect(first.distribution).toEqual(second.distribution);
  });

  it("rejects Fastly automatic sampling", () => {
    expect(() =>
      sampleProviderIps({
        providerId: "fastly",
        count: 50,
        family: 4,
      }),
    ).toThrow(
      "Provider fastly does not have verified automatic Edge ranges",
    );
  });

  it("rejects invalid sample counts", () => {
    for (const count of [0, -1, 1.5, 100001]) {
      expect(() =>
        sampleProviderIps({
          providerId: "cloudflare",
          count,
          family: 4,
        }),
      ).toThrow(
        "Sample count must be an integer between 1 and 100000",
      );
    }
  });

  it("rejects invalid address families", () => {
    expect(() =>
      sampleProviderIps({
        providerId: "cloudflare",
        count: 10,
        family: 5 as 4,
      }),
    ).toThrow("Invalid IP address family");
  });

  it("rejects an invalid random source", () => {
    expect(() =>
      sampleProviderIps({
        providerId: "cloudflare",
        count: 10,
        family: 4,
        random: () => 1,
      }),
    ).toThrow(
      "Random source must return a number between 0 and 1",
    );
  });
});

describe("Manual IP range sampling", () => {
  it("samples unique IPv4 addresses from a CIDR", () => {
    const result = sampleIpRanges({
      ranges: ["192.0.2.0/29"],
      count: 6,
      random: () => 0,
    });

    expect(result.selectedCount).toBe(6);
    expect(result.addresses).toHaveLength(6);
    expect(result.truncated).toBe(false);

    const uniqueIps = new Set(
      result.addresses.map((item) => item.ip),
    );

    expect(uniqueIps.size).toBe(6);

    for (const item of result.addresses) {
      expect(parseIp(item.ip)?.version).toBe(4);
      expect(isIpInCidr(item.ip, "192.0.2.0/29")).toBe(true);
    }
  });

  it("samples unique IPv6 addresses from a very large CIDR", () => {
    const result = sampleIpRanges({
      ranges: ["2606:4700::/32"],
      count: 12,
      random: () => 0,
    });

    expect(result.selectedCount).toBe(12);
    expect(result.addresses).toHaveLength(12);

    const uniqueIps = new Set(
      result.addresses.map((item) => item.ip),
    );

    expect(uniqueIps.size).toBe(12);

    for (const item of result.addresses) {
      expect(parseIp(item.ip)?.version).toBe(6);
      expect(isIpInCidr(item.ip, "2606:4700::/32")).toBe(true);
    }
  });

  it("samples from mixed IPv4 and IPv6 ranges", () => {
    const result = sampleIpRanges({
      ranges: [
        "192.0.2.0/30",
        "2001:db8::/126",
      ],
      count: 8,
      random: () => 0,
    });

    expect(result.selectedCount).toBe(8);

    expect(
      result.addresses.filter((item) => item.version === 4),
    ).toHaveLength(4);

    expect(
      result.addresses.filter((item) => item.version === 6),
    ).toHaveLength(4);

    expect(
      result.distribution.reduce((sum, item) => sum + item.count, 0),
    ).toBe(8);
  });

  it("returns all available addresses when the requested count exceeds capacity", () => {
    const result = sampleIpRanges({
      ranges: ["192.0.2.0/31"],
      count: 5,
      random: () => 0,
    });

    expect(result.selectedCount).toBe(2);
    expect(result.addresses).toHaveLength(2);
    expect(result.truncated).toBe(true);
  });

  it("deduplicates equivalent CIDR entries", () => {
    const result = sampleIpRanges({
      ranges: [
        "192.0.2.0/30",
        "192.0.2.1/30",
      ],
      count: 4,
      random: () => 0,
    });

    expect(result.selectedCount).toBe(4);
    expect(result.distribution).toHaveLength(1);
    expect(result.distribution[0]?.cidr).toBe("192.0.2.0/30");
  });

  it("rejects overlapping manual ranges", () => {
    expect(() =>
      sampleIpRanges({
        ranges: [
          "192.0.2.0/24",
          "192.0.2.0/25",
        ],
        count: 10,
        random: () => 0,
      }),
    ).toThrow("Manual IP ranges overlap");
  });

  it("rejects invalid CIDRs and empty range lists", () => {
    expect(() =>
      sampleIpRanges({
        ranges: ["not-a-cidr"],
        count: 5,
      }),
    ).toThrow("Invalid IP range");

    expect(() =>
      sampleIpRanges({
        ranges: [],
        count: 5,
      }),
    ).toThrow("At least one IP range is required");
  });
});