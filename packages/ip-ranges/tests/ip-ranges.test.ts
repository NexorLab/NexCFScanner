import { describe, expect, it } from "vitest";

import {
  isIpInCidr,
  isIpInRanges,
  normalizeCidr,
  normalizeIp,
  parseCidr,
  parseIp,
} from "../src";

describe("IPv4 parsing", () => {
  it("parses a valid IPv4 address", () => {
    const result = parseIp("192.0.2.1");

    expect(result).not.toBeNull();
    expect(result?.version).toBe(4);
    expect(result?.bits).toBe(32);
    expect(result?.normalized).toBe("192.0.2.1");
    expect(result?.value).toBe(3221225985n);
  });

  it("rejects invalid IPv4 addresses", () => {
    expect(parseIp("256.0.0.1")).toBeNull();
    expect(parseIp("192.0.2")).toBeNull();
    expect(parseIp("192.0.2.1.5")).toBeNull();
    expect(parseIp("192.00.2.1")).toBeNull();
    expect(parseIp("192.0.-1.1")).toBeNull();
  });

  it("normalizes IPv4 addresses", () => {
    expect(normalizeIp("192.0.2.1")).toBe("192.0.2.1");
    expect(normalizeIp("invalid")).toBeNull();
  });
});

describe("IPv6 parsing", () => {
  it("parses a fully expanded IPv6 address", () => {
    const result = parseIp(
      "2001:0db8:0000:0000:0000:0000:0000:0001",
    );

    expect(result).not.toBeNull();
    expect(result?.version).toBe(6);
    expect(result?.bits).toBe(128);
    expect(result?.normalized).toBe("2001:db8:0:0:0:0:0:1");
  });

  it("parses compressed IPv6 addresses", () => {
    expect(parseIp("2001:db8::1")?.normalized)
      .toBe("2001:db8:0:0:0:0:0:1");

    expect(parseIp("::1")?.normalized)
      .toBe("0:0:0:0:0:0:0:1");

    expect(parseIp("::")?.normalized)
      .toBe("0:0:0:0:0:0:0:0");
  });

  it("parses IPv4-embedded IPv6 addresses", () => {
    expect(parseIp("::ffff:192.0.2.1")?.normalized)
      .toBe("0:0:0:0:0:ffff:c000:201");
  });

  it("rejects invalid IPv6 addresses", () => {
    expect(parseIp("2001:::1")).toBeNull();
    expect(parseIp("2001:db8::gggg")).toBeNull();
    expect(parseIp("1:2:3:4:5:6:7")).toBeNull();
    expect(parseIp("1:2:3:4:5:6:7:8:9")).toBeNull();
    expect(parseIp("2001:db8::1%eth0")).toBeNull();
  });
});

describe("IPv4 CIDR", () => {
  it("calculates the network range for a /24", () => {
    const result = parseCidr("192.0.2.129/24");

    expect(result).not.toBeNull();
    expect(result?.version).toBe(4);
    expect(result?.prefix).toBe(24);
    expect(result?.normalized).toBe("192.0.2.0/24");
    expect(result?.first).toBe(parseIp("192.0.2.0")?.value);
    expect(result?.last).toBe(parseIp("192.0.2.255")?.value);
  });

  it("supports the /32 single-address range", () => {
    const result = parseCidr("192.0.2.10/32");

    expect(result?.first).toBe(result?.last);
    expect(result?.normalized).toBe("192.0.2.10/32");
  });

  it("supports the /0 full IPv4 range", () => {
    const result = parseCidr("0.0.0.0/0");

    expect(result?.first).toBe(0n);
    expect(result?.last).toBe((1n << 32n) - 1n);
  });

  it("normalizes CIDR network addresses", () => {
    expect(normalizeCidr("10.20.30.40/16"))
      .toBe("10.20.0.0/16");
  });
});

describe("IPv6 CIDR", () => {
  it("calculates the network range for a /48", () => {
    const result = parseCidr("2001:db8:abcd:12::1/48");

    expect(result).not.toBeNull();
    expect(result?.version).toBe(6);
    expect(result?.prefix).toBe(48);
    expect(result?.normalized)
      .toBe("2001:db8:abcd:0:0:0:0:0/48");
  });

  it("supports the /128 single-address range", () => {
    const result = parseCidr("::1/128");

    expect(result?.first).toBe(1n);
    expect(result?.last).toBe(1n);
  });

  it("supports the /0 full IPv6 range", () => {
    const result = parseCidr("::/0");

    expect(result?.first).toBe(0n);
    expect(result?.last).toBe((1n << 128n) - 1n);
  });

  it("rejects invalid CIDR prefixes", () => {
    expect(parseCidr("192.0.2.1/33")).toBeNull();
    expect(parseCidr("2001:db8::1/129")).toBeNull();
    expect(parseCidr("192.0.2.1/-1")).toBeNull();
    expect(parseCidr("192.0.2.1/24/8")).toBeNull();
    expect(parseCidr("192.0.2.1/024")).toBeNull();
    expect(parseCidr("invalid/24")).toBeNull();
  });

  it("treats an address without a prefix as a single-address range", () => {
    expect(parseCidr("192.0.2.1")?.normalized)
      .toBe("192.0.2.1/32");

    expect(parseCidr("2001:db8::1")?.normalized)
      .toBe("2001:db8:0:0:0:0:0:1/128");
  });
});

describe("IP membership", () => {
  it("checks IPv4 membership in a CIDR range", () => {
    expect(isIpInCidr("192.0.2.1", "192.0.2.0/24")).toBe(true);
    expect(isIpInCidr("192.0.2.255", "192.0.2.0/24")).toBe(true);
    expect(isIpInCidr("192.0.3.1", "192.0.2.0/24")).toBe(false);
  });

  it("checks IPv6 membership in a CIDR range", () => {
    expect(isIpInCidr("2001:db8::1", "2001:db8::/32")).toBe(true);
    expect(isIpInCidr("2001:db9::1", "2001:db8::/32")).toBe(false);
  });

  it("does not match different IP versions", () => {
    expect(isIpInCidr("192.0.2.1", "::/0")).toBe(false);
    expect(isIpInCidr("::1", "0.0.0.0/0")).toBe(false);
  });

  it("returns false for invalid IPs and CIDRs", () => {
    expect(isIpInCidr("invalid", "192.0.2.0/24")).toBe(false);
    expect(isIpInCidr("192.0.2.1", "invalid")).toBe(false);
  });

  it("checks membership across multiple ranges", () => {
    const ranges = [
      "10.0.0.0/8",
      "192.0.2.0/24",
      "2001:db8::/32",
    ];

    expect(isIpInRanges("10.1.2.3", ranges)).toBe(true);
    expect(isIpInRanges("192.0.2.50", ranges)).toBe(true);
    expect(isIpInRanges("2001:db8::1", ranges)).toBe(true);
    expect(isIpInRanges("172.16.0.1", ranges)).toBe(false);
  });
});
