export type IpVersion = 4 | 6;

export interface ParsedIp {
  version: IpVersion;
  bits: 32 | 128;
  value: bigint;
  normalized: string;
}

export interface ParsedCidr {
  version: IpVersion;
  bits: 32 | 128;
  prefix: number;
  network: bigint;
  first: bigint;
  last: bigint;
  normalized: string;
}

function parseIPv4(input: string): ParsedIp | null {
  const octets = input.split(".");

  if (octets.length !== 4) {
    return null;
  }

  let value = 0n;
  const normalized: string[] = [];

  for (const octet of octets) {
    if (!/^(0|[1-9]\d{0,2})$/.test(octet)) {
      return null;
    }

    const number = Number(octet);

    if (number > 255) {
      return null;
    }

    value = (value << 8n) | BigInt(number);
    normalized.push(String(number));
  }

  return {
    version: 4,
    bits: 32,
    value,
    normalized: normalized.join("."),
  };
}

function parseIPv6(input: string): ParsedIp | null {
  let address = input.toLowerCase();

  // Zone identifiers are intentionally not supported.
  if (address.includes("%")) {
    return null;
  }

  // Convert an embedded IPv4 address into two IPv6 groups.
  if (address.includes(".")) {
    const separator = address.lastIndexOf(":");

    if (separator < 0) {
      return null;
    }

    const ipv4 = parseIPv4(address.slice(separator + 1));

    if (!ipv4) {
      return null;
    }

    const high = Number((ipv4.value >> 16n) & 0xffffn);
    const low = Number(ipv4.value & 0xffffn);

    address =
      `${address.slice(0, separator + 1)}` +
      `${high.toString(16)}:${low.toString(16)}`;
  }

  let groups: string[];

  const compressionIndex = address.indexOf("::");

  if (compressionIndex >= 0) {
    // Only one "::" compression marker is allowed.
    if (
      address.indexOf("::", compressionIndex + 2) !== -1
    ) {
      return null;
    }

    const leftText = address.slice(0, compressionIndex);
    const rightText = address.slice(compressionIndex + 2);

    const left = leftText === "" ? [] : leftText.split(":");
    const right = rightText === "" ? [] : rightText.split(":");

    const existingGroups = left.length + right.length;

    // "::" must represent at least one zero group.
    if (existingGroups >= 8) {
      return null;
    }

    const zeroGroups = Array(8 - existingGroups).fill("0");

    groups = [...left, ...zeroGroups, ...right];
  } else {
    groups = address.split(":");

    if (groups.length !== 8) {
      return null;
    }
  }

  if (
    groups.length !== 8 ||
    groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))
  ) {
    return null;
  }

  let value = 0n;

  for (const group of groups) {
    value = (value << 16n) | BigInt(`0x${group}`);
  }

  return {
    version: 6,
    bits: 128,
    value,
    normalized: groups
      .map((group) => Number.parseInt(group, 16).toString(16))
      .join(":"),
  };
}

export function formatIp(value: bigint, version: IpVersion): string {
  if (version === 4) {
    const octets: string[] = [];

    for (let index = 3; index >= 0; index--) {
      const shift = BigInt(index * 8);
      const octet = Number((value >> shift) & 0xffn);
      octets.push(String(octet));
    }

    return octets.join(".");
  }

  const groups: string[] = [];

  for (let index = 7; index >= 0; index--) {
    const shift = BigInt(index * 16);
    const group = Number((value >> shift) & 0xffffn);
    groups.push(group.toString(16));
  }

  return groups.join(":");
}

export function parseIp(input: string): ParsedIp | null {
  const address = input.trim();

  if (!address) {
    return null;
  }

  return address.includes(":")
    ? parseIPv6(address)
    : parseIPv4(address);
}

export function normalizeIp(input: string): string | null {
  return parseIp(input)?.normalized ?? null;
}

export function parseCidr(input: string): ParsedCidr | null {
  const parts = input.trim().split("/");

  if (parts.length < 1 || parts.length > 2) {
    return null;
  }

  const parsedIp = parseIp(parts[0]);

  if (!parsedIp) {
    return null;
  }

  const prefixText = parts[1]?.trim();

  if (
    prefixText !== undefined &&
    !/^(0|[1-9]\d*)$/.test(prefixText)
  ) {
    return null;
  }

  const prefix = prefixText === undefined
    ? parsedIp.bits
    : Number(prefixText);

  if (
    !Number.isInteger(prefix) ||
    prefix < 0 ||
    prefix > parsedIp.bits
  ) {
    return null;
  }

  const bits = BigInt(parsedIp.bits);
  const hostBits = bits - BigInt(prefix);

  const maxValue = (1n << bits) - 1n;
  const hostMask = hostBits === 0n
    ? 0n
    : (1n << hostBits) - 1n;

  const networkMask = maxValue ^ hostMask;
  const network = parsedIp.value & networkMask;

  const first = network;
  const last = network | hostMask;

  return {
    version: parsedIp.version,
    bits: parsedIp.bits,
    prefix,
    network,
    first,
    last,
    normalized: `${formatIp(network, parsedIp.version)}/${prefix}`,
  };
}

export function normalizeCidr(input: string): string | null {
  return parseCidr(input)?.normalized ?? null;
}

export function isIpInCidr(
  ip: string,
  cidr: string,
): boolean {
  const parsedIp = parseIp(ip);
  const parsedCidr = parseCidr(cidr);

  if (!parsedIp || !parsedCidr) {
    return false;
  }

  if (parsedIp.version !== parsedCidr.version) {
    return false;
  }

  return (
    parsedIp.value >= parsedCidr.first &&
    parsedIp.value <= parsedCidr.last
  );
}

export function isIpInRanges(
  ip: string,
  ranges: readonly string[],
): boolean {
  const parsedIp = parseIp(ip);

  if (!parsedIp) {
    return false;
  }

  for (const range of ranges) {
    const cidr = parseCidr(range);

    if (!cidr || cidr.version !== parsedIp.version) {
      continue;
    }

    if (
      parsedIp.value >= cidr.first &&
      parsedIp.value <= cidr.last
    ) {
      return true;
    }
  }

  return false;
}
