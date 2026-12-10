import type { ScanTarget } from "@nexcfscanner/shared";

import {
  parseCidr,
  parseIp,
  sampleIpRanges,
  sampleProviderIps,
  type ParsedCidr,
  type ParsedIp,
  type ProviderId,
  type SamplingFamily,
  type RandomSource,
  type RangeSampleDistribution,
} from "@nexcfscanner/ip-ranges";

// --------------------------------------------------
// Manual Scan Plan
// --------------------------------------------------

export interface ScanPlanOptions {
  ips: readonly string[];
  ports: readonly number[];
  servername: string;
  includeRanges?: readonly string[];
  excludeRanges?: readonly string[];
  ipRegex?: string;
  maxIps?: number;
}

export interface ScanPlanStats {
  inputIpCount: number;
  uniqueIpCount: number;
  selectedIpCount: number;
  invalidIpCount: number;
  duplicateIpCount: number;
  regexMismatchCount: number;
  notIncludedCount: number;
  excludedIpCount: number;
  limitExceededCount: number;
}

export interface ScanPlan {
  targets: ScanTarget[];
  totalIps: number;
  totalTargets: number;
  ports: number[];
  stats: ScanPlanStats;
}

// --------------------------------------------------
// Provider Scan Plan
// --------------------------------------------------

export interface ProviderScanPlanTarget extends ScanTarget {
  providerId: ProviderId;
  providerName: string;
  ipVersion: 4 | 6;
  sourceRange: string;
}

export interface ProviderScanMetadata {
  id: ProviderId;
  name: string;
  family: SamplingFamily;
  requestedIpCount: number;
  sampledIpCount: number;
  selectedIpCount: number;
  truncated: boolean;
  distribution: RangeSampleDistribution[];
}

export interface ProviderScanPlanOptions {
  providerId: ProviderId;
  count: number;
  family?: SamplingFamily;
  ports: readonly number[];
  servername: string;
  includeRanges?: readonly string[];
  excludeRanges?: readonly string[];
  ipRegex?: string;
  random?: RandomSource;
}

export interface ProviderScanPlan
  extends Omit<ScanPlan, "targets"> {
  targets: ProviderScanPlanTarget[];
  provider: ProviderScanMetadata;
}

// --------------------------------------------------
// Internal Helpers
// --------------------------------------------------

const DEFAULT_MANUAL_CIDR_SAMPLE_COUNT = 100;
const MAX_MANUAL_CIDR_SAMPLE_COUNT = 100_000;

function compileRanges(
  ranges: readonly string[],
  label: string,
): ParsedCidr[] {
  return ranges.map((range, index) => {
    const parsed = parseCidr(range);

    if (!parsed) {
      throw new Error(
        `${label}[${index}] is not a valid IP range: ${range}`,
      );
    }

    return parsed;
  });
}

function matchesAnyRange(
  ip: ParsedIp,
  ranges: readonly ParsedCidr[],
): boolean {
  return ranges.some(
    (range) =>
      range.version === ip.version &&
      ip.value >= range.first &&
      ip.value <= range.last,
  );
}

function normalizePorts(
  ports: readonly number[],
): number[] {
  if (ports.length === 0) {
    throw new Error("At least one port is required");
  }

  const uniquePorts = new Set<number>();

  for (const port of ports) {
    if (
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535
    ) {
      throw new Error(`Invalid port: ${port}`);
    }

    uniquePorts.add(port);
  }

  return [...uniquePorts];
}

function compileIpRegex(
  pattern?: string,
): RegExp | null {
  const normalizedPattern = pattern?.trim();

  if (!normalizedPattern) {
    return null;
  }

  try {
    return new RegExp(normalizedPattern);
  } catch {
    throw new Error("Invalid IP regular expression");
  }
}

// --------------------------------------------------
// Manual Scan Plan Builder
// --------------------------------------------------

export function createScanPlan(
  options: ScanPlanOptions,
): ScanPlan {
  const {
    ips,
    ports,
    servername,
    includeRanges = [],
    excludeRanges = [],
    ipRegex,
    maxIps,
  } = options;

  const normalizedServername = servername.trim();

  if (!normalizedServername) {
    throw new Error("SNI servername is required");
  }

  if (
    maxIps !== undefined &&
    (!Number.isInteger(maxIps) || maxIps < 1)
  ) {
    throw new Error(
      "Maximum IP count must be a positive integer",
    );
  }

  const normalizedPorts = normalizePorts(ports);

  const include = compileRanges(
    includeRanges,
    "includeRanges",
  );

  const exclude = compileRanges(
    excludeRanges,
    "excludeRanges",
  );

  const regex = compileIpRegex(ipRegex);

  const seen = new Set<string>();
  const candidates: string[] = [];
  const manualRanges: string[] = [];

  const stats: ScanPlanStats = {
    inputIpCount: ips.length,
    uniqueIpCount: 0,
    selectedIpCount: 0,
    invalidIpCount: 0,
    duplicateIpCount: 0,
    regexMismatchCount: 0,
    notIncludedCount: 0,
    excludedIpCount: 0,
    limitExceededCount: 0,
  };

  for (const input of ips) {
    if (input.includes("/")) {
      const parsedRange = parseCidr(input);

      if (!parsedRange) {
        stats.invalidIpCount++;
      } else {
        manualRanges.push(parsedRange.normalized);
      }

      continue;
    }

    const parsed = parseIp(input);

    if (!parsed) {
      stats.invalidIpCount++;
      continue;
    }

    const ip = parsed.normalized;

    if (seen.has(ip)) {
      stats.duplicateIpCount++;
      continue;
    }

    seen.add(ip);
    stats.uniqueIpCount++;

    if (regex && !regex.test(ip)) {
      stats.regexMismatchCount++;
      continue;
    }

    if (
      include.length > 0 &&
      !matchesAnyRange(parsed, include)
    ) {
      stats.notIncludedCount++;
      continue;
    }

    if (matchesAnyRange(parsed, exclude)) {
      stats.excludedIpCount++;
      continue;
    }

    candidates.push(ip);
  }

  const effectiveMaxIps = maxIps ??
    (manualRanges.length > 0
      ? DEFAULT_MANUAL_CIDR_SAMPLE_COUNT
      : undefined);

  if (manualRanges.length > 0 && effectiveMaxIps !== undefined) {
    const sampleCount = Math.min(
      MAX_MANUAL_CIDR_SAMPLE_COUNT,
      effectiveMaxIps + candidates.length,
    );

    const sampled = sampleIpRanges({
      ranges: manualRanges,
      count: sampleCount,
    });

    for (const sample of sampled.addresses) {
      const parsed = parseIp(sample.ip);

      if (!parsed) {
        continue;
      }

      const ip = parsed.normalized;

      if (seen.has(ip)) {
        stats.duplicateIpCount++;
        continue;
      }

      seen.add(ip);
      stats.uniqueIpCount++;

      if (regex && !regex.test(ip)) {
        stats.regexMismatchCount++;
        continue;
      }

      if (
        include.length > 0 &&
        !matchesAnyRange(parsed, include)
      ) {
        stats.notIncludedCount++;
        continue;
      }

      if (matchesAnyRange(parsed, exclude)) {
        stats.excludedIpCount++;
        continue;
      }

      candidates.push(ip);
    }
  }

  const selectedIps = effectiveMaxIps === undefined
    ? candidates
    : candidates.slice(0, effectiveMaxIps);

  stats.selectedIpCount = selectedIps.length;

  stats.limitExceededCount =
    candidates.length - selectedIps.length;

  const targets: ScanTarget[] = [];

  for (const ip of selectedIps) {
    for (const port of normalizedPorts) {
      targets.push({
        ip,
        port,
        servername: normalizedServername,
      });
    }
  }

  return {
    targets,
    totalIps: selectedIps.length,
    totalTargets: targets.length,
    ports: normalizedPorts,
    stats,
  };
}

// --------------------------------------------------
// Provider Scan Plan Builder
// --------------------------------------------------

export function createProviderScanPlan(
  options: ProviderScanPlanOptions,
): ProviderScanPlan {
  const {
    providerId,
    count,
    family = 4,
    ports,
    servername,
    includeRanges = [],
    excludeRanges = [],
    ipRegex,
    random,
  } = options;

  const sampled = sampleProviderIps({
    providerId,
    count,
    family,
    ...(random ? { random } : {}),
  });

  const scanPlan = createScanPlan({
    ips: sampled.addresses.map((address) => address.ip),
    ports,
    servername,
    includeRanges,
    excludeRanges,
    ipRegex,
  });

  const sampledByIp = new Map(
    sampled.addresses.map((address) => [
      address.ip,
      address,
    ]),
  );

  const targets: ProviderScanPlanTarget[] =
    scanPlan.targets.map((target) => {
      const address = sampledByIp.get(target.ip);

      if (!address) {
        throw new Error(
          `Provider metadata not found for IP: ${target.ip}`,
        );
      }

      return {
        ...target,
        providerId: address.providerId,
        providerName: address.providerName,
        ipVersion: address.version,
        sourceRange: address.sourceRange,
      };
    });

  const selectedIpCount = scanPlan.totalIps;

  return {
    ...scanPlan,
    targets,
    provider: {
      id: sampled.providerId,
      name: sampled.providerName,
      family: sampled.family,
      requestedIpCount: sampled.requestedCount,
      sampledIpCount: sampled.selectedCount,
      selectedIpCount,
      truncated:
        sampled.truncated ||
        selectedIpCount < sampled.selectedCount,
      distribution: sampled.distribution,
    },
  };
}
