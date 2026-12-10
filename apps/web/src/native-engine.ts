import { Capacitor, registerPlugin } from "@capacitor/core";
import {
  createProviderScanPlan,
  createScanPlan,
} from "@nexcfscanner/scanner-core";
import type {
  ScanTarget,
} from "@nexcfscanner/shared";

type ScanAction = "pause" | "resume" | "cancel";

const LIMITS = {
  maxInputIps: 20_000,
  maxPorts: 32,
  maxRanges: 256,
  maxTargets: 50_000,
  maxConcurrency: 20,
  defaultConcurrency: 10,
  defaultTimeoutMs: 7_000,
};

interface NativePlanSummary {
  totalIps: number;
  totalTargets: number;
  ports: number[];
  stats: ReturnType<typeof createScanPlan>["stats"];
  provider?: ReturnType<typeof createProviderScanPlan>["provider"];
}

interface NativeCreateScanOptions {
  targets: ScanTarget[];
  plan: NativePlanSummary;
  concurrency: number;
  timeoutMs: number;
}

interface NativeScannerPlugin {
  getHealth(): Promise<unknown>;
  createScan(options: NativeCreateScanOptions): Promise<unknown>;
  getScan(options: {
    scanId: string;
    after: number;
  }): Promise<unknown>;
  performScanAction(options: {
    scanId: string;
    action: ScanAction;
  }): Promise<unknown>;
}

const NativeScanner =
  registerPlugin<NativeScannerPlugin>("NativeScanner");

export function isAndroidNativePlatform(): boolean {
  return (
    Capacitor.isNativePlatform() &&
    Capacitor.getPlatform() === "android"
  );
}

interface NativeRequestOptions {
  method?: string;
  body?: BodyInit | null;
}

function readJsonBody(
  body: BodyInit | null | undefined,
): Record<string, unknown> {
  if (typeof body !== "string") {
    throw new Error("Invalid native scan request body");
  }

  const parsed: unknown = JSON.parse(body);

  if (
    typeof parsed !== "object" ||
    parsed === null ||
    Array.isArray(parsed)
  ) {
    throw new Error("Invalid native scan request");
  }

  return parsed as Record<string, unknown>;
}

function readStringArray(
  value: unknown,
  field: string,
  maxLength: number,
  required = false,
): string[] {
  if (value === undefined && !required) return [];

  if (
    !Array.isArray(value) ||
    value.length > maxLength ||
    !value.every((item) => typeof item === "string")
  ) {
    throw new Error(`Invalid ${field}`);
  }

  return value;
}

function readInteger(
  value: unknown,
  fallback: number,
  field: string,
  min: number,
  max: number,
): number {
  const result = value === undefined ? fallback : value;

  if (
    typeof result !== "number" ||
    !Number.isInteger(result) ||
    result < min ||
    result > max
  ) {
    throw new Error(`Invalid ${field}`);
  }

  return result;
}

function buildNativeScanOptions(
  input: Record<string, unknown>,
): NativeCreateScanOptions {
  const ports = input.ports;

  if (
    !Array.isArray(ports) ||
    ports.length === 0 ||
    ports.length > LIMITS.maxPorts
  ) {
    throw new Error("At least one valid port is required");
  }

  if (!ports.every((port) => typeof port === "number")) {
    throw new Error("Invalid port");
  }

  if (typeof input.servername !== "string") {
    throw new Error("servername must be a string");
  }

  const servername = input.servername.trim();

  if (!servername || servername.length > 253) {
    throw new Error("Invalid SNI servername");
  }

  const includeRanges = readStringArray(
    input.includeRanges,
    "includeRanges",
    LIMITS.maxRanges,
  );

  const excludeRanges = readStringArray(
    input.excludeRanges,
    "excludeRanges",
    LIMITS.maxRanges,
  );

  let ipRegex: string | undefined;

  if (input.ipRegex !== undefined) {
    if (
      typeof input.ipRegex !== "string" ||
      input.ipRegex.length > 256
    ) {
      throw new Error("Invalid IP regular expression");
    }

    ipRegex = input.ipRegex;
  }

  const concurrency = readInteger(
    input.concurrency,
    LIMITS.defaultConcurrency,
    "concurrency",
    1,
    LIMITS.maxConcurrency,
  );

  const timeoutMs = readInteger(
    input.timeoutMs,
    LIMITS.defaultTimeoutMs,
    "timeoutMs",
    1_000,
    30_000,
  );

  const common = {
    ports,
    servername,
    includeRanges,
    excludeRanges,
    ...(ipRegex === undefined ? {} : { ipRegex }),
  };

  let plan;

  if (input.providerId !== undefined) {
    if (
      input.providerId !== "cloudflare" &&
      input.providerId !== "fastly"
    ) {
      throw new Error("Unsupported provider ID");
    }

    const uniquePortCount = new Set(ports).size;
    const maxProviderIps = Math.floor(
      LIMITS.maxTargets / uniquePortCount,
    );

    const count = readInteger(
      input.count,
      0,
      "count",
      1,
      maxProviderIps,
    );

    const family = input.family === undefined ? 4 : input.family;

    if (family !== 4 && family !== 6 && family !== "both") {
      throw new Error('family must be 4, 6, or "both"');
    }

    plan = createProviderScanPlan({
      providerId: input.providerId,
      count,
      family,
      ...common,
    });
  } else {
    const ips = readStringArray(
      input.ips,
      "ips",
      LIMITS.maxInputIps,
      true,
    );

    const maxIps = input.maxIps === undefined
      ? undefined
      : readInteger(
          input.maxIps,
          1,
          "maxIps",
          1,
          LIMITS.maxInputIps,
        );

    plan = createScanPlan({
      ips,
      ...common,
      ...(maxIps === undefined ? {} : { maxIps }),
    });
  }

  if (plan.totalTargets === 0 || plan.totalIps === 0) {
    throw new Error(
      "No valid scan targets remain after applying filters",
    );
  }

  if (plan.totalTargets > LIMITS.maxTargets) {
    throw new Error(
      `Scan exceeds the maximum of ${LIMITS.maxTargets} targets`,
    );
  }

  const { targets, ...planSummary } = plan;

  return {
    targets,
    plan: planSummary,
    concurrency,
    timeoutMs,
  };
}

export async function nativeEngineRequest<T>(
  path: string,
  options: NativeRequestOptions,
): Promise<T> {
  const method = (options.method ?? "GET").toUpperCase();

  if (path === "/health" && method === "GET") {
    return await NativeScanner.getHealth() as T;
  }

  if (path === "/scans" && method === "POST") {
    const input = readJsonBody(options.body);
    const scanOptions = buildNativeScanOptions(input);

    return await NativeScanner.createScan(scanOptions) as T;
  }

  const url = new URL(
    path,
    "https://nexcfscanner.invalid",
  );

  const actionMatch =
    /^\/scans\/([0-9a-f-]{36})\/(pause|resume|cancel)$/i.exec(
      url.pathname,
    );

  if (actionMatch && method === "POST") {
    return await NativeScanner.performScanAction({
      scanId: actionMatch[1],
      action: actionMatch[2] as ScanAction,
    }) as T;
  }

  const scanMatch =
    /^\/scans\/([0-9a-f-]{36})$/i.exec(url.pathname);

  if (scanMatch && method === "GET") {
    const afterText = url.searchParams.get("after") ?? "0";

    if (!/^\d+$/.test(afterText)) {
      throw new Error("Invalid results cursor");
    }

    const after = Number(afterText);

    if (!Number.isSafeInteger(after)) {
      throw new Error("Invalid results cursor");
    }

    return await NativeScanner.getScan({
      scanId: scanMatch[1],
      after,
    }) as T;
  }

  throw new Error(
    `Unsupported native engine request: ${method} ${path}`,
  );
}
