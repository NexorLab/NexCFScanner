import { spawn } from "node:child_process";

import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";

import {
  randomBytes,
  randomUUID,
} from "node:crypto";

import {
  createScanPlan,
  createProviderScanPlan,
} from "@nexcfscanner/scanner-core";

import {
  ScanController,
  type ScanSnapshot,
} from "./controller.js";

import {
  initializeGeoIp,
  lookupCountryCode,
} from "./geoip.js";

import { serveWebUi } from "./static.js";
import {
  isAuthorized,
  type AuthConfig,
} from "./auth.js";

import type {
  ProbeOptions,
  ProbeResult,
} from "./probe.js";

// --------------------------------------------------
// Configuration
// --------------------------------------------------

const HOST = "127.0.0.1";
const PORT = 3210;
const IS_PRODUCTION = process.env.NODE_ENV === "production";

function openBrowser(): void {
  if (!IS_PRODUCTION || process.platform !== "win32") return;

  const browser = spawn(
    "cmd.exe",
    ["/c", "start", "", `http://${HOST}:${PORT}`],
    {
      detached: true,
      stdio: "ignore",
      windowsHide: true,
    },
  );

  browser.on("error", (error: Error) => {
    console.warn(
      "[Local Engine] Could not open browser:",
      error.message,
    );
  });

  browser.unref();
}

const MAX_REQUEST_BYTES = 1024 * 1024;
const MAX_INPUT_IPS = 20000;
const MAX_PORTS = 32;
const MAX_RANGES = 256;
const MAX_TARGETS = 50000;

const MAX_CONCURRENCY = 100;
const MAX_ACTIVE_SCANS = 2;
const MAX_STORED_SCANS = 20;

const DEFAULT_CONCURRENCY = 20;
const DEFAULT_TIMEOUT_MS = 7000;

const ALLOWED_ORIGINS = new Set(
  (
    process.env.NEXCF_ALLOWED_ORIGINS ??
    (IS_PRODUCTION ? `http://${HOST}:${PORT}` : "http://localhost:5173,http://127.0.0.1:5173")
  )
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean),
);

const TOKEN = randomBytes(32).toString("hex");
const SESSION_TOKEN = randomBytes(32).toString("hex");

const AUTH_CONFIG: AuthConfig = {
  isProduction: IS_PRODUCTION,
  token: TOKEN,
  sessionToken: SESSION_TOKEN,
};

// --------------------------------------------------
// Types
// --------------------------------------------------

interface ManagedScan {
  id: string;
  controller: ScanController;
  snapshot: ScanSnapshot;
  results: ProbeResult[];
  createdAt: number;
  updatedAt: number;

  plan: {
    totalIps: number;
    totalTargets: number;
    ports: number[];
    stats: ReturnType<typeof createScanPlan>["stats"];
    provider?: ReturnType<typeof createProviderScanPlan>["provider"];
  };
}

interface CommonScanInput {
  ports: number[];
  servername: string;
  includeRanges: string[];
  excludeRanges: string[];
  ipRegex?: string;
  concurrency: number;
  timeoutMs: number;
}

interface ManualScanInput extends CommonScanInput {
  ips: string[];
  maxIps?: number;
  providerId?: never;
  count?: never;
  family?: never;
}

interface ProviderScanInput extends CommonScanInput {
  providerId: "cloudflare" | "fastly";
  count: number;
  family?: 4 | 6 | "both";
  ips?: never;
  maxIps?: never;
}

type CreateScanInput = ManualScanInput | ProviderScanInput;

class HttpError extends Error {
  constructor(
    readonly statusCode: number,
    message: string,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

// --------------------------------------------------
// In-memory scan registry
// --------------------------------------------------

const scans = new Map<string, ManagedScan>();

function isActiveStatus(status: ScanSnapshot["status"]): boolean {
  return (
    status === "running" ||
    status === "pausing" ||
    status === "paused"
  );
}

function makeScanRoom(): boolean {
  if (scans.size < MAX_STORED_SCANS) {
    return true;
  }

  const completedScans = [...scans.values()]
    .filter(
      (scan) =>
        scan.snapshot.status === "completed" ||
        scan.snapshot.status === "cancelled",
    )
    .sort((a, b) => a.createdAt - b.createdAt);

  while (
    scans.size >= MAX_STORED_SCANS &&
    completedScans.length > 0
  ) {
    const oldest = completedScans.shift();

    if (oldest) {
      scans.delete(oldest.id);
    }
  }

  return scans.size < MAX_STORED_SCANS;
}

// --------------------------------------------------
// HTTP helpers
// --------------------------------------------------

function sendJson(
  response: ServerResponse,
  status: number,
  data: unknown,
): void {
  if (response.destroyed || response.writableEnded) {
    return;
  }

  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });

  response.end(JSON.stringify(data));
}

function isObject(
  value: unknown,
): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value)
  );
}

async function readJsonBody(
  request: IncomingMessage,
): Promise<unknown> {
  const contentType = request.headers["content-type"]
    ?.split(";")[0]
    ?.trim()
    .toLowerCase();

  if (contentType !== "application/json") {
    throw new HttpError(415, "Content-Type must be application/json");
  }

  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk)
      ? chunk
      : Buffer.from(chunk);

    totalBytes += buffer.length;

    if (totalBytes > MAX_REQUEST_BYTES) {
      throw new HttpError(413, "Request body is too large");
    }

    chunks.push(buffer);
  }

  if (totalBytes === 0) {
    throw new HttpError(400, "Request body is empty");
  }

  try {
    return JSON.parse(
      Buffer.concat(chunks).toString("utf8"),
    ) as unknown;
  } catch {
    throw new HttpError(400, "Invalid JSON body");
  }
}

// --------------------------------------------------
// Request validation
// --------------------------------------------------

function readStringArray(
  body: Record<string, unknown>,
  field: string,
  maxItems: number,
  required = false,
): string[] {
  const value = body[field];

  if (value === undefined && !required) {
    return [];
  }

  if (!Array.isArray(value)) {
    throw new HttpError(400, `${field} must be an array`);
  }

  if (value.length > maxItems) {
    throw new HttpError(
      400,
      `${field} exceeds the maximum item count`,
    );
  }

  if (!value.every((item) => typeof item === "string")) {
    throw new HttpError(
      400,
      `${field} must contain only strings`,
    );
  }

  if (value.some((item) => item.length > 256)) {
    throw new HttpError(
      400,
      `${field} contains an item that is too long`,
    );
  }

  return value as string[];
}

function readNumberArray(
  body: Record<string, unknown>,
  field: string,
  maxItems: number,
): number[] {
  const value = body[field];

  if (!Array.isArray(value)) {
    throw new HttpError(400, `${field} must be an array`);
  }

  if (value.length > maxItems) {
    throw new HttpError(
      400,
      `${field} exceeds the maximum item count`,
    );
  }

  if (!value.every((item) => typeof item === "number")) {
    throw new HttpError(
      400,
      `${field} must contain only numbers`,
    );
  }

  return value as number[];
}

function readInteger(
  value: unknown,
  fallback: number,
  field: string,
  min: number,
  max: number,
): number {
  if (value === undefined) {
    return fallback;
  }

  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new HttpError(
      400,
      `${field} must be an integer between ${min} and ${max}`,
    );
  }

  return value;
}
function parseCreateScanInput(value: unknown): CreateScanInput {
  if (!isObject(value)) {
    throw new HttpError(400, "Invalid scan request");
  }

  const ports = readNumberArray(
    value,
    "ports",
    MAX_PORTS,
  );

  if (
    ports.length === 0 ||
    !ports.every(
      (port) =>
        Number.isInteger(port) &&
        port >= 1 &&
        port <= 65535,
    )
  ) {
    throw new HttpError(
      400,
      "At least one valid port is required",
    );
  }

  if (typeof value.servername !== "string") {
    throw new HttpError(400, "servername must be a string");
  }

  const servername = value.servername.trim();

  if (!servername || servername.length > 253) {
    throw new HttpError(400, "Invalid SNI servername");
  }

  const includeRanges = readStringArray(
    value,
    "includeRanges",
    MAX_RANGES,
  );

  const excludeRanges = readStringArray(
    value,
    "excludeRanges",
    MAX_RANGES,
  );

  let ipRegex: string | undefined;

  if (value.ipRegex !== undefined) {
    if (
      typeof value.ipRegex !== "string" ||
      value.ipRegex.length > 256
    ) {
      throw new HttpError(400, "Invalid IP regular expression");
    }

    ipRegex = value.ipRegex;
  }

  const concurrency = readInteger(
    value.concurrency,
    DEFAULT_CONCURRENCY,
    "concurrency",
    1,
    MAX_CONCURRENCY,
  );

  const timeoutMs = readInteger(
    value.timeoutMs,
    DEFAULT_TIMEOUT_MS,
    "timeoutMs",
    1000,
    30000,
  );

  const common = {
    ports,
    servername,
    includeRanges,
    excludeRanges,
    ...(ipRegex === undefined ? {} : { ipRegex }),
    concurrency,
    timeoutMs,
  };

  // Provider-based scan
  if (value.providerId !== undefined) {
    if (
      value.providerId !== "cloudflare" &&
      value.providerId !== "fastly"
    ) {
      throw new HttpError(400, "Unsupported provider ID");
    }

    if (value.count === undefined) {
      throw new HttpError(400, "count is required for provider scans");
    }

    const uniquePortCount = new Set(ports).size;
    const maxProviderIps = Math.floor(
      MAX_TARGETS / uniquePortCount,
    );

    const count = readInteger(
      value.count,
      0,
      "count",
      1,
      maxProviderIps,
    );

    let family: 4 | 6 | "both" = 4;

    if (value.family !== undefined) {
      if (
        value.family !== 4 &&
        value.family !== 6 &&
        value.family !== "both"
      ) {
        throw new HttpError(
          400,
          'family must be 4, 6, or "both"',
        );
      }

      family = value.family;
    }

    return {
      ...common,
      providerId: value.providerId,
      count,
      family,
    };
  }

  // Manual IP scan (backward compatible)
  const ips = readStringArray(
    value,
    "ips",
    MAX_INPUT_IPS,
    true,
  );

  const maxIps = value.maxIps === undefined
    ? undefined
    : readInteger(
        value.maxIps,
        1,
        "maxIps",
        1,
        MAX_INPUT_IPS,
      );

  return {
    ...common,
    ips,
    ...(maxIps === undefined ? {} : { maxIps }),
  };
}


// --------------------------------------------------
function createManagedScan(
  input: CreateScanInput,
): ManagedScan {
  let plan:
    | ReturnType<typeof createScanPlan>
    | ReturnType<typeof createProviderScanPlan>;

  try {
    if ("providerId" in input && input.providerId !== undefined) {
      plan = createProviderScanPlan({
        providerId: input.providerId,
        count: input.count,
        family: input.family,
        ports: input.ports,
        servername: input.servername,
        includeRanges: input.includeRanges,
        excludeRanges: input.excludeRanges,
        ipRegex: input.ipRegex,
      });
    } else {
      plan = createScanPlan({
        ips: input.ips,
        ports: input.ports,
        servername: input.servername,
        includeRanges: input.includeRanges,
        excludeRanges: input.excludeRanges,
        ipRegex: input.ipRegex,
        maxIps: input.maxIps,
      });
    }
  } catch (error) {
    if (error instanceof HttpError) {
      throw error;
    }

    throw new HttpError(
      422,
      error instanceof Error
        ? error.message
        : "Unable to create scan plan",
    );
  }

  if (plan.totalIps === 0 || plan.totalTargets === 0) {
    throw new HttpError(
      422,
      "No valid scan targets remain after applying filters",
    );
  }

  if (plan.totalTargets > MAX_TARGETS) {
    throw new HttpError(
      413,
      `Scan exceeds the maximum of ${MAX_TARGETS} targets`,
    );
  }

  const id = randomUUID();
  const now = Date.now();

  const targets: ProbeOptions[] = plan.targets.map((target) => ({
    ip: target.ip,
    port: target.port,
    servername: target.servername,
    timeoutMs: input.timeoutMs,
  }));

  let record: ManagedScan;

  const controller = new ScanController({
    targets,
    concurrency: input.concurrency,

    onResult: (result) => {
      record.results.push({
        ...result,
        countryCode: lookupCountryCode(result.ip),
      });
      record.updatedAt = Date.now();
    },

    onChange: (snapshot) => {
      record.snapshot = snapshot;
      record.updatedAt = Date.now();
    },
  });

  record = {
    id,
    controller,
    snapshot: controller.getSnapshot(),
    results: [],
    createdAt: now,
    updatedAt: now,
    plan: {
      totalIps: plan.totalIps,
      totalTargets: plan.totalTargets,
      ports: plan.ports,
      stats: plan.stats,
      ...("provider" in plan
        ? { provider: plan.provider }
        : {}),
    },
  };

  scans.set(id, record);

  // Start the scan without blocking the HTTP response.
  void controller.start().catch((error: unknown) => {
    console.error(
      `[Local Engine] Scan ${id} failed:`,
      error instanceof Error ? error.message : String(error),
    );
  });

  return record;
}


// --------------------------------------------------
// API handlers
// --------------------------------------------------

function handleCreateScan(
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  return readJsonBody(request).then((body) => {
    const input = parseCreateScanInput(body);

    const activeCount = [...scans.values()].filter(
      (scan) => isActiveStatus(scan.snapshot.status),
    ).length;

    if (activeCount >= MAX_ACTIVE_SCANS) {
      throw new HttpError(
        429,
        "Maximum number of active scans reached",
      );
    }

    if (!makeScanRoom()) {
      throw new HttpError(
        429,
        "Scan history is full",
      );
    }

    const scan = createManagedScan(input);

    sendJson(response, 201, {
      id: scan.id,
      status: scan.snapshot.status,
      createdAt: scan.createdAt,
      plan: scan.plan,
      snapshot: scan.snapshot,
    });
  });
}

function handleGetScan(
  scan: ManagedScan,
  url: URL,
  response: ServerResponse,
): void {
  const afterText = url.searchParams.get("after") ?? "0";

  if (!/^\d+$/.test(afterText)) {
    throw new HttpError(400, "Invalid results cursor");
  }

  const after = Number(afterText);

  if (
    !Number.isSafeInteger(after) ||
    after > scan.results.length
  ) {
    throw new HttpError(400, "Results cursor is out of range");
  }

  const pageSize = 500;

  const results = scan.results.slice(
    after,
    after + pageSize,
  );

  const nextCursor = after + results.length;

  sendJson(response, 200, {
    id: scan.id,
    createdAt: scan.createdAt,
    updatedAt: scan.updatedAt,
    snapshot: scan.snapshot,
    plan: scan.plan,
    results,
    nextCursor,
    hasMore: nextCursor < scan.results.length,
    resultsCount: scan.results.length,
  });
}

function handleScanAction(
  scan: ManagedScan,
  action: string,
  response: ServerResponse,
): void {
  switch (action) {
    case "pause":
      scan.controller.pause();
      break;

    case "resume":
      scan.controller.resume();
      break;

    case "cancel":
      scan.controller.cancel();
      break;

    default:
      throw new HttpError(404, "Unknown scan action");
  }

  scan.updatedAt = Date.now();

  sendJson(response, 200, {
    id: scan.id,
    snapshot: scan.controller.getSnapshot(),
  });
}

// --------------------------------------------------
// Main request handler
// --------------------------------------------------

async function handleRequest(
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  const expectedHost = `${HOST}:${PORT}`;

  // Reject unexpected Host headers to mitigate DNS rebinding.
  if (request.headers.host !== expectedHost) {
    sendJson(response, 403, {
      error: "Invalid Host header",
    });
    return;
  }

  const requestUrl = new URL(
    request.url ?? "/",
    `http://${expectedHost}`,
  );

  const isApiRequest =
    requestUrl.pathname === "/health" ||
    requestUrl.pathname === "/scans" ||
    requestUrl.pathname.startsWith("/scans/") ||
    /^\/scans\/[0-9a-f-]{36}(?:\/(?:pause|resume|cancel))?$/.test(
      requestUrl.pathname,
    );

  const origin = request.headers.origin;
  const isSafeMethod =
    request.method === "GET" || request.method === "HEAD";

  if (origin && !ALLOWED_ORIGINS.has(origin)) {
    sendJson(response, 403, {
      error: "Origin not allowed",
    });
    return;
  }

  if (!origin && !isSafeMethod) {
    sendJson(response, 403, {
      error: "Origin header required",
    });
    return;
  }

  if (origin) {
    response.setHeader("Access-Control-Allow-Origin", origin);
    response.setHeader("Vary", "Origin");
    response.setHeader(
      "Access-Control-Allow-Methods",
      "GET, POST, OPTIONS",
    );
    response.setHeader(
      "Access-Control-Allow-Headers",
      "Authorization, Content-Type",
    );
    response.setHeader("Access-Control-Max-Age", "300");
  }
  if (request.method === "OPTIONS") {
    response.writeHead(204);
    response.end();
    return;
  }

  if (!isApiRequest) {
    const served = await serveWebUi(
      request,
      response,
      requestUrl.pathname,
      IS_PRODUCTION ? SESSION_TOKEN : undefined,
    );

    if (served) return;
  }

  if (!isAuthorized(request.headers, AUTH_CONFIG)) {
    sendJson(response, 401, {
      error: "Unauthorized",
    });
    return;
  }

  const url = new URL(
    request.url ?? "/",
    `http://${expectedHost}`,
  );

  if (url.pathname === "/health") {
    if (request.method !== "GET") {
      throw new HttpError(405, "Method not allowed");
    }

    sendJson(response, 200, {
      status: "ok",
      service: "NexCFScanner Local Engine",
      version: "0.1.0",
    });

    return;
  }

  if (url.pathname === "/scans") {
    if (request.method !== "POST") {
      throw new HttpError(405, "Method not allowed");
    }

    await handleCreateScan(request, response);
    return;
  }

  const actionMatch = /^\/scans\/([0-9a-f-]{36})\/(pause|resume|cancel)$/.exec(
    url.pathname,
  );

  if (actionMatch) {
    if (request.method !== "POST") {
      throw new HttpError(405, "Method not allowed");
    }

    const scan = scans.get(actionMatch[1]);

    if (!scan) {
      throw new HttpError(404, "Scan not found");
    }

    handleScanAction(
      scan,
      actionMatch[2],
      response,
    );

    return;
  }

  const scanMatch = /^\/scans\/([0-9a-f-]{36})$/.exec(
    url.pathname,
  );

  if (scanMatch) {
    if (request.method !== "GET") {
      throw new HttpError(405, "Method not allowed");
    }

    const scan = scans.get(scanMatch[1]);

    if (!scan) {
      throw new HttpError(404, "Scan not found");
    }

    handleGetScan(scan, url, response);
    return;
  }

  throw new HttpError(404, "Not found");
}

// --------------------------------------------------
// Server
// --------------------------------------------------

const server = createServer((request, response) => {
  void handleRequest(request, response).catch((error: unknown) => {
    if (error instanceof HttpError) {
      sendJson(response, error.statusCode, {
        error: error.message,
      });
      return;
    }

    console.error(
      "[Local Engine] Request error:",
      error instanceof Error ? error.message : String(error),
    );

    sendJson(response, 500, {
      error: "Internal server error",
    });
  });
});

server.on("error", (error: NodeJS.ErrnoException) => {
  console.error("Local Engine server error:", error.message);
  process.exitCode = 1;
});

void initializeGeoIp().finally(() => {
  server.listen(PORT, HOST, () => {
    console.log("");
    console.log("NexCFScanner Local Engine");
    console.log("------------------------");
    console.log(`Address: http://${HOST}:${PORT}`);
    console.log(`Allowed UI origins: ${[...ALLOWED_ORIGINS].join(", ")}`);
    console.log("");
    if (!IS_PRODUCTION) {
      console.log("Authentication token:");
      console.log(TOKEN);
      console.log("");
      console.log("Keep this token private.");
    }

    console.log("Press Ctrl+C to stop the service.");
    openBrowser();
  });
});
