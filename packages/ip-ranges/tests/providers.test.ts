import { describe, expect, it } from "vitest";

import {
  PROVIDER_IDS,
  PROVIDER_REGISTRY,
  isProviderAutomaticallyScannable,
} from "../src/providers";

import { parseCidr } from "../src";

describe("Provider Registry", () => {
  it("registers Cloudflare and Fastly", () => {
    expect(PROVIDER_IDS).toEqual([
      "cloudflare",
      "fastly",
    ]);
  });

  it("registers Cloudflare as an automatic Edge provider", () => {
    const provider = PROVIDER_REGISTRY.cloudflare;

    expect(provider.networkRole).toBe("edge-ingress");
    expect(provider.scanAvailability).toBe("automatic");
    expect(isProviderAutomaticallyScannable("cloudflare")).toBe(true);

    expect(provider.ipv4Ranges).toHaveLength(15);
    expect(provider.ipv6Ranges).toHaveLength(7);

    expect(provider.ipv4Ranges).toContain("104.16.0.0/13");
    expect(provider.ipv6Ranges).toContain("2606:4700::/32");
  });

  it("keeps Fastly published ranges separate from automatic Edge targets", () => {
    const provider = PROVIDER_REGISTRY.fastly;

    expect(provider.networkRole).toBe("origin-egress");
    expect(provider.scanAvailability).toBe("manual-only");
    expect(isProviderAutomaticallyScannable("fastly")).toBe(false);

    expect(provider.ipv4Ranges).toHaveLength(0);
    expect(provider.ipv6Ranges).toHaveLength(0);
  });

  it("retains the published Fastly IP ranges as reference data", () => {
    const ranges = PROVIDER_REGISTRY.fastly.publishedRanges;

    expect(ranges).toBeDefined();
    expect(ranges?.ipv4).toHaveLength(21);
    expect(ranges?.ipv6).toHaveLength(3);

    expect(ranges?.ipv4).toContain("151.101.0.0/16");
    expect(ranges?.ipv6).toContain("2a04:4e40::/32");
    expect(ranges?.ipv6).toContain("2a04:4e42::/31");
  });

  it("contains only valid Cloudflare IPv4 ranges", () => {
    const provider = PROVIDER_REGISTRY.cloudflare;

    for (const range of provider.ipv4Ranges) {
      const parsed = parseCidr(range);

      expect(
        parsed,
        `Invalid Cloudflare IPv4 range: ${range}`,
      ).not.toBeNull();

      expect(parsed?.version).toBe(4);
      expect(parsed?.normalized).toBe(range);
    }
  });

  it("contains only valid Cloudflare IPv6 ranges", () => {
    const provider = PROVIDER_REGISTRY.cloudflare;

    for (const range of provider.ipv6Ranges) {
      const parsed = parseCidr(range);

      expect(
        parsed,
        `Invalid Cloudflare IPv6 range: ${range}`,
      ).not.toBeNull();

      expect(parsed?.version).toBe(6);

      const normalized = parsed?.normalized;
      expect(normalized).toBeDefined();

      const reparsed = parseCidr(normalized!);

      expect(reparsed?.version).toBe(6);
      expect(reparsed?.network).toBe(parsed?.network);
      expect(reparsed?.last).toBe(parsed?.last);
    }
  });

  it("validates all published Fastly IPv4 ranges", () => {
    const ranges = PROVIDER_REGISTRY.fastly.publishedRanges;

    for (const range of ranges?.ipv4 ?? []) {
      const parsed = parseCidr(range);

      expect(
        parsed,
        `Invalid Fastly IPv4 range: ${range}`,
      ).not.toBeNull();

      expect(parsed?.version).toBe(4);
    }
  });

  it("validates all published Fastly IPv6 ranges", () => {
    const ranges = PROVIDER_REGISTRY.fastly.publishedRanges;

    for (const range of ranges?.ipv6 ?? []) {
      const parsed = parseCidr(range);

      expect(
        parsed,
        `Invalid Fastly IPv6 range: ${range}`,
      ).not.toBeNull();

      expect(parsed?.version).toBe(6);

      const normalized = parsed?.normalized;
      expect(normalized).toBeDefined();

      const reparsed = parseCidr(normalized!);

      expect(reparsed?.network).toBe(parsed?.network);
      expect(reparsed?.last).toBe(parsed?.last);
    }
  });

  it("does not contain duplicate ranges within provider datasets", () => {
    for (const providerId of PROVIDER_IDS) {
      const provider = PROVIDER_REGISTRY[providerId];

      const activeRanges = [
        ...provider.ipv4Ranges,
        ...provider.ipv6Ranges,
      ];

      expect(new Set(activeRanges).size).toBe(activeRanges.length);

      if (provider.publishedRanges) {
        const publishedRanges = [
          ...provider.publishedRanges.ipv4,
          ...provider.publishedRanges.ipv6,
        ];

        expect(new Set(publishedRanges).size)
          .toBe(publishedRanges.length);
      }
    }
  });

  it("contains official source URLs", () => {
    expect(PROVIDER_REGISTRY.cloudflare.sources.ipv4)
      .toBe("https://www.cloudflare.com/ips-v4");

    expect(PROVIDER_REGISTRY.cloudflare.sources.ipv6)
      .toBe("https://www.cloudflare.com/ips-v6");

    expect(PROVIDER_REGISTRY.fastly.sources.api)
      .toBe("https://api.fastly.com/public-ip-list");
  });

  it("records the announced future Fastly range activation", () => {
    const changes = PROVIDER_REGISTRY.fastly.scheduledChanges;

    expect(changes).toHaveLength(1);
    expect(changes?.[0]?.activeFrom)
      .toBe("2027-01-11T00:00:00Z");

    expect(changes?.[0]?.ipv4Add).toContain("90.98.0.0/17");

    expect(changes?.[0]?.ipv6Replace).toContainEqual({
      from: "2a04:4e42::/32",
      to: "2a04:4e42::/31",
    });
  });
});
