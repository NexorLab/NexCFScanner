import { readFile } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import type {
  IncomingMessage,
  ServerResponse,
} from "node:http";

const DEFAULT_WEB_DIST_DIRECTORY = fileURLToPath(
  new URL("../../web/dist/", import.meta.url),
);

const WEB_DIST_DIRECTORY = resolve(
  process.env.NEXCFSCANNER_WEB_DIST_DIR ??
    DEFAULT_WEB_DIST_DIRECTORY,
);

const CONTENT_TYPES: Record<string, string> = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".ico": "image/x-icon",
  ".jpeg": "image/jpeg",
  ".jpg": "image/jpeg",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ttf": "font/ttf",
  ".txt": "text/plain; charset=utf-8",
  ".webp": "image/webp",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

function isMissingFile(error: unknown): boolean {
  if (typeof error !== "object" || error === null || !("code" in error)) {
    return false;
  }

  return (
    error.code === "ENOENT" ||
    error.code === "ENOTDIR" ||
    error.code === "EISDIR"
  );
}

async function readStaticFile(path: string): Promise<Buffer | null> {
  try {
    return await readFile(path);
  } catch (error) {
    if (isMissingFile(error)) return null;
    throw error;
  }
}

function sendNotFound(response: ServerResponse): void {
  response.writeHead(404, {
    "Content-Type": "text/plain; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  response.end("Not Found");
}

export async function serveWebUi(
  request: IncomingMessage,
  response: ServerResponse,
  pathname: string,
  sessionToken?: string,
): Promise<boolean> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return false;
  }

  let decodedPath: string;

  try {
    decodedPath = decodeURIComponent(pathname);
  } catch {
    response.writeHead(400, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    });
    response.end("Invalid URL path");
    return true;
  }

  if (decodedPath.includes("\0")) {
    response.writeHead(400);
    response.end();
    return true;
  }

  const relativePath =
    decodedPath === "/" ? "index.html" : decodedPath.replace(/^\/+/, "");

  const candidatePath = resolve(WEB_DIST_DIRECTORY, relativePath);
  const rootPrefix = `${WEB_DIST_DIRECTORY}${sep}`;

  if (
    candidatePath !== WEB_DIST_DIRECTORY &&
    !candidatePath.startsWith(rootPrefix)
  ) {
    response.writeHead(400, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    });
    response.end("Invalid URL path");
    return true;
  }

  let filePath = candidatePath;
  let content = await readStaticFile(filePath);

  if (!content) {
    const isAssetRequest =
      decodedPath.startsWith("/assets/") ||
      extname(decodedPath) !== "";

    if (isAssetRequest) {
      sendNotFound(response);
      return true;
    }

    filePath = resolve(WEB_DIST_DIRECTORY, "index.html");
    content = await readStaticFile(filePath);
  }

  if (!content) {
    response.writeHead(503, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    });
    response.end(
      "NexCFScanner Web UI is not built. Run the Web UI production build first.",
    );
    return true;
  }

  const extension = extname(filePath).toLowerCase();
  const contentType =
    CONTENT_TYPES[extension] ?? "application/octet-stream";

  const isHashedAsset = decodedPath.startsWith("/assets/");

  const headers: Record<string, string> = {
    "Content-Type": contentType,
    "Content-Length": String(content.length),
    "Cache-Control": isHashedAsset
      ? "public, max-age=31536000, immutable"
      : "no-cache",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
  };

  if (
    extension === ".html" &&
    request.method === "GET" &&
    sessionToken
  ) {
    headers["Set-Cookie"] =
      `nexcfscanner_session=${sessionToken}; HttpOnly; SameSite=Strict; Path=/`;
  }

  response.writeHead(200, headers);

  response.end(request.method === "HEAD" ? undefined : content);
  return true;
}