import {
  mkdtemp,
  mkdir,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createServer,
  type AddressInfo,
} from "node:http";

import {
  afterAll,
  beforeAll,
  describe,
  expect,
  it,
} from "vitest";

import type {
  IncomingMessage,
  ServerResponse,
} from "node:http";

const originalDataDirectory =
  process.env.NEXCFSCANNER_WEB_DIST_DIR;

const testDirectory = await mkdtemp(
  join(tmpdir(), "nexcfscanner-static-"),
);

process.env.NEXCFSCANNER_WEB_DIST_DIR = testDirectory;

const { serveWebUi } = await import("../src/static");

const indexContent = "<!doctype html><title>NexCFScanner Test</title>";

let server: ReturnType<typeof createServer>;
let baseUrl: string;

beforeAll(async () => {
  await mkdir(join(testDirectory, "assets"), { recursive: true });

  await writeFile(
    join(testDirectory, "index.html"),
    indexContent,
    "utf8",
  );

  await writeFile(
    join(testDirectory, "assets", "app-abc123.js"),
    "console.log('NexCFScanner');",
    "utf8",
  );

  server = createServer((request, response) => {
    const url = new URL(
      request.url ?? "/",
      `http://${request.headers.host}`,
    );

    void serveWebUi(
      request,
      response,
      url.pathname,
      "test-session-token",
    ).then((handled) => {
      if (!handled) {
        response.writeHead(404);
        response.end();
      }
    }).catch(() => {
      if (!response.headersSent) {
        response.writeHead(500);
      }
      response.end();
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });

  const address = server.address();

  if (!address || typeof address === "string") {
    throw new Error("Could not determine test server address");
  }

  baseUrl = `http://127.0.0.1:${(address as AddressInfo).port}`;
});

afterAll(async () => {
  if (server?.listening) {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => {
        if (error) reject(error);
        else resolve();
      });
    });
  }

  await rm(testDirectory, { recursive: true, force: true });

  if (originalDataDirectory === undefined) {
    delete process.env.NEXCFSCANNER_WEB_DIST_DIR;
  } else {
    process.env.NEXCFSCANNER_WEB_DIST_DIR =
      originalDataDirectory;
  }
});

describe("serveWebUi", () => {
  it("serves the application shell and issues an HttpOnly session cookie", async () => {
    const response = await fetch(`${baseUrl}/`);
    const content = await response.text();

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
    expect(content).toBe(indexContent);

    const cookie = response.headers.get("set-cookie");

    expect(cookie).toContain("nexcfscanner_session=test-session-token");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Strict");
    expect(cookie).toContain("Path=/");
  });

  it("serves JavaScript assets with the correct MIME type and cache policy", async () => {
    const response = await fetch(
      `${baseUrl}/assets/app-abc123.js`,
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain(
      "text/javascript",
    );
    expect(response.headers.get("cache-control")).toContain(
      "immutable",
    );
    expect(await response.text()).toContain("NexCFScanner");
  });

  it("falls back to index.html for client-side routes", async () => {
    const response = await fetch(
      `${baseUrl}/settings/network`,
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
    expect(await response.text()).toBe(indexContent);
  });

  it("returns 404 for missing assets", async () => {
    const response = await fetch(
      `${baseUrl}/assets/missing.js`,
    );

    expect(response.status).toBe(404);
  });

  it("supports HEAD without returning a response body", async () => {
    const response = await fetch(`${baseUrl}/`, {
      method: "HEAD",
    });

    expect(response.status).toBe(200);
    expect(await response.text()).toBe("");
  });

  it("rejects encoded path traversal", async () => {
    let statusCode = 0;
    let responseBody = "";

    const fakeRequest = {
      method: "GET",
    } as IncomingMessage;

    const fakeResponse = {
      writeHead(status: number) {
        statusCode = status;
        return this;
      },
      end(body?: string | Buffer) {
        responseBody = body?.toString() ?? "";
        return this;
      },
    } as unknown as ServerResponse;

    const handled = await serveWebUi(
      fakeRequest,
      fakeResponse,
      "/%2e%2e/secret.txt",
    );

    expect(handled).toBe(true);
    expect(statusCode).toBe(400);
    expect(responseBody).toBe("Invalid URL path");
  });
});