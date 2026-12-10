import {
  formatIp,
  parseCidr,
  type IpVersion,
  type ParsedCidr,
} from "./ip.js";

import {
  getProvider,
  isProviderAutomaticallyScannable,
  type ProviderId,
} from "./providers.js";

export type SamplingFamily = 4 | 6 | "both";

export type RandomSource = () => number;

export interface ProviderSamplingOptions {
  providerId: ProviderId;
  count: number;
  family?: SamplingFamily;
  random?: RandomSource;
}

export interface SampledProviderIp {
  ip: string;
  version: IpVersion;
  providerId: ProviderId;
  providerName: string;
  sourceRange: string;
}

export interface RangeSampleDistribution {
  cidr: string;
  version: IpVersion;
  count: number;
}

export interface ProviderSamplingResult {
  providerId: ProviderId;
  providerName: string;
  family: SamplingFamily;
  requestedCount: number;
  selectedCount: number;
  truncated: boolean;
  addresses: SampledProviderIp[];
  distribution: RangeSampleDistribution[];
}

export interface IpRangeSamplingOptions {
  ranges: readonly string[];
  count: number;
  random?: RandomSource;
}

export interface SampledRangeIp {
  ip: string;
  version: IpVersion;
  sourceRange: string;
}

export interface IpRangeSamplingResult {
  requestedCount: number;
  selectedCount: number;
  truncated: boolean;
  addresses: SampledRangeIp[];
  distribution: RangeSampleDistribution[];
}
interface RangePool {
  cidr: string;
  parsed: ParsedCidr;
  capacity: bigint;
  selectedCount: number;
}

const MAX_SAMPLE_COUNT = 100000;
const RANDOM_BITS = 53;
const RANDOM_BASE = 2 ** RANDOM_BITS;
const MAX_RANDOM_ATTEMPTS = 1024;

function validateRandomValue(value: number): void {
  if (
    !Number.isFinite(value) ||
    value < 0 ||
    value >= 1
  ) {
    throw new Error(
      "Random source must return a number between 0 and 1",
    );
  }
}

function randomBigIntBelow(
  limitExclusive: bigint,
  random: RandomSource,
): bigint {
  if (limitExclusive <= 0n) {
    throw new Error("Random limit must be positive");
  }

  if (limitExclusive === 1n) {
    return 0n;
  }

  const bitLength = (
    limitExclusive - 1n
  ).toString(2).length;

  const chunkCount = Math.ceil(bitLength / RANDOM_BITS);

  const mask = (1n << BigInt(bitLength)) - 1n;

  for (
    let attempt = 0;
    attempt < MAX_RANDOM_ATTEMPTS;
    attempt++
  ) {
    let value = 0n;

    for (let index = 0; index < chunkCount; index++) {
      const randomValue = random();

      validateRandomValue(randomValue);

      const chunk = BigInt(
        Math.floor(randomValue * RANDOM_BASE),
      );

      value = (value << BigInt(RANDOM_BITS)) | chunk;
    }

    value &= mask;

    if (value < limitExclusive) {
      return value;
    }
  }

  throw new Error(
    "Random source could not produce a valid value",
  );
}

function shuffle<T>(
  items: T[],
  random: RandomSource,
): T[] {
  const result = [...items];

  for (let index = result.length - 1; index > 0; index--) {
    const swapIndex = Number(
      randomBigIntBelow(
        BigInt(index + 1),
        random,
      ),
    );

    [result[index], result[swapIndex]] = [
      result[swapIndex],
      result[index],
    ];
  }

  return result;
}

function sampleOffsetsWithoutReplacement(
  capacity: bigint,
  count: number,
  random: RandomSource,
): bigint[] {
  if (
    count < 0 ||
    BigInt(count) > capacity
  ) {
    throw new Error("Invalid sample size for IP range");
  }

  if (count === 0) {
    return [];
  }

  const selected = new Set<bigint>();

  // Floyd's algorithm: uniformly sample without replacement.
  const start = capacity - BigInt(count);

  for (
    let current = start;
    current < capacity;
    current++
  ) {
    const candidate = randomBigIntBelow(
      current + 1n,
      random,
    );

    selected.add(
      selected.has(candidate)
        ? current
        : candidate,
    );
  }

  return [...selected];
}

function validateDisjointRanges(
  pools: readonly RangePool[],
  overlapLabel = "Provider ranges overlap",
): void {
  const sorted = [...pools].sort((a, b) => {
    if (a.parsed.version !== b.parsed.version) {
      return a.parsed.version - b.parsed.version;
    }

    if (a.parsed.first < b.parsed.first) {
      return -1;
    }

    if (a.parsed.first > b.parsed.first) {
      return 1;
    }

    return 0;
  });

  for (let index = 1; index < sorted.length; index++) {
    const previous = sorted[index - 1];
    const current = sorted[index];

    if (
      previous.parsed.version === current.parsed.version &&
      current.parsed.first <= previous.parsed.last
    ) {
      throw new Error(
        `${overlapLabel}: ${previous.cidr} and ${current.cidr}`,
      );
    }
  }
}

function buildRangePools(
  ranges: readonly string[],
): RangePool[] {
  return ranges.map((cidr) => {
    const parsed = parseCidr(cidr);

    if (!parsed) {
      throw new Error(
        `Invalid provider CIDR: ${cidr}`,
      );
    }

    return {
      cidr,
      parsed,
      capacity: parsed.last - parsed.first + 1n,
      selectedCount: 0,
    };
  });
}

function allocateSamples(
  pools: RangePool[],
  requestedCount: number,
): number {
  let remaining = requestedCount;

  // Redistribute quota when a small range reaches capacity.
  while (remaining > 0) {
    const activePools = pools.filter(
      (pool) =>
        BigInt(pool.selectedCount) < pool.capacity,
    );

    if (activePools.length === 0) {
      break;
    }

    const baseQuota = Math.floor(
      remaining / activePools.length,
    );

    const remainder = remaining % activePools.length;

    let allocatedThisRound = 0;

    for (
      let index = 0;
      index < activePools.length;
      index++
    ) {
      const pool = activePools[index];

      const desired = baseQuota +
        (index < remainder ? 1 : 0);

      if (desired === 0) {
        continue;
      }

      const available =
        pool.capacity - BigInt(pool.selectedCount);

      const actual = available < BigInt(desired)
        ? Number(available)
        : desired;

      pool.selectedCount += actual;

      allocatedThisRound += actual;
    }

    if (allocatedThisRound === 0) {
      break;
    }

    remaining -= allocatedThisRound;
  }

  return requestedCount - remaining;
}

export function sampleProviderIps(
  options: ProviderSamplingOptions,
): ProviderSamplingResult {
  const {
    providerId,
    count,
    family = 4,
    random = Math.random,
  } = options;

  if (
    !Number.isInteger(count) ||
    count < 1 ||
    count > MAX_SAMPLE_COUNT
  ) {
    throw new Error(
      `Sample count must be an integer between 1 and ${MAX_SAMPLE_COUNT}`,
    );
  }

  if (
    family !== 4 &&
    family !== 6 &&
    family !== "both"
  ) {
    throw new Error("Invalid IP address family");
  }

  if (!isProviderAutomaticallyScannable(providerId)) {
    throw new Error(
      `Provider ${providerId} does not have verified automatic Edge ranges`,
    );
  }

  const provider = getProvider(providerId);

  const selectedRanges: string[] = [];

  if (family === 4 || family === "both") {
    selectedRanges.push(...provider.ipv4Ranges);
  }

  if (family === 6 || family === "both") {
    selectedRanges.push(...provider.ipv6Ranges);
  }

  if (selectedRanges.length === 0) {
    throw new Error(
      `Provider ${providerId} has no ranges for the selected family`,
    );
  }

  const pools = buildRangePools(selectedRanges);

  validateDisjointRanges(pools);

  // Randomize range order to avoid favoring fixed list positions.
  const orderedPools = shuffle(pools, random);

  const selectedCount = allocateSamples(
    orderedPools,
    count,
  );

  const addresses: SampledProviderIp[] = [];
  const distribution: RangeSampleDistribution[] = [];

  for (const pool of orderedPools) {
    if (pool.selectedCount === 0) {
      continue;
    }

    const offsets = sampleOffsetsWithoutReplacement(
      pool.capacity,
      pool.selectedCount,
      random,
    );

    distribution.push({
      cidr: pool.cidr,
      version: pool.parsed.version,
      count: offsets.length,
    });

    for (const offset of offsets) {
      const value = pool.parsed.first + offset;

      addresses.push({
        ip: formatIp(value, pool.parsed.version),
        version: pool.parsed.version,
        providerId,
        providerName: provider.name,
        sourceRange: pool.cidr,
      });
    }
  }

  const shuffledAddresses = shuffle(
    addresses,
    random,
  );

  return {
    providerId,
    providerName: provider.name,
    family,
    requestedCount: count,
    selectedCount: shuffledAddresses.length,
    truncated: shuffledAddresses.length < count,
    addresses: shuffledAddresses,
    distribution,
  };
}


export function sampleIpRanges(
  options: IpRangeSamplingOptions,
): IpRangeSamplingResult {
  const {
    ranges,
    count,
    random = Math.random,
  } = options;

  if (
    !Number.isInteger(count) ||
    count < 1 ||
    count > MAX_SAMPLE_COUNT
  ) {
    throw new Error(
      `Sample count must be an integer between 1 and ${MAX_SAMPLE_COUNT}`,
    );
  }

  if (ranges.length === 0) {
    throw new Error("At least one IP range is required");
  }

  const uniqueRanges = new Map<string, ParsedCidr>();

  for (const range of ranges) {
    const parsed = parseCidr(range);

    if (!parsed) {
      throw new Error(`Invalid IP range: ${range}`);
    }

    uniqueRanges.set(parsed.normalized, parsed);
  }

  const pools: RangePool[] = [...uniqueRanges].map(
    ([cidr, parsed]) => ({
      cidr,
      parsed,
      capacity: parsed.last - parsed.first + 1n,
      selectedCount: 0,
    }),
  );

  validateDisjointRanges(
    pools,
    "Manual IP ranges overlap",
  );

  const orderedPools = shuffle(pools, random);

  const selectedCount = allocateSamples(
    orderedPools,
    count,
  );

  const addresses: SampledRangeIp[] = [];
  const distribution: RangeSampleDistribution[] = [];

  for (const pool of orderedPools) {
    if (pool.selectedCount === 0) {
      continue;
    }

    const offsets = sampleOffsetsWithoutReplacement(
      pool.capacity,
      pool.selectedCount,
      random,
    );

    distribution.push({
      cidr: pool.cidr,
      version: pool.parsed.version,
      count: offsets.length,
    });

    for (const offset of offsets) {
      const value = pool.parsed.first + offset;

      addresses.push({
        ip: formatIp(value, pool.parsed.version),
        version: pool.parsed.version,
        sourceRange: pool.cidr,
      });
    }
  }

  const shuffledAddresses = shuffle(addresses, random);

  return {
    requestedCount: count,
    selectedCount: shuffledAddresses.length,
    truncated: shuffledAddresses.length < count,
    addresses: shuffledAddresses,
    distribution,
  };
}