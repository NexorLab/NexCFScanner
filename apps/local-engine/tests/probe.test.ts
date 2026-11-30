
import {
  createServer,
  type Socket,
} from "node:net";

import {
  describe,
  expect,
  it,
} from "vitest";

import { probeTls } from "../src/probe";

describe("probeTls validation", () => {
  const validOptions = {
    ip: "104.17.45.12",
    port: 443,
    servername: "cloudflare.com",
  };

  it("rejects an invalid IP address", () => {
    expect(() =>
      probeTls({ ...validOptions, ip: "999.999.999.999" }),
    ).toThrow("Invalid IP address");
  });

  it("rejects an invalid port", () => {
    expect(() =>
      probeTls({ ...validOptions, port: 65536 }),
    ).toThrow("Invalid port");
  });

  it("rejects port zero", () => {
    expect(() =>
      probeTls({ ...validOptions, port: 0 }),
    ).toThrow("Invalid port");
  });

  it("rejects an empty SNI servername", () => {
    expect(() =>
      probeTls({ ...validOptions, servername: " " }),
    ).toThrow("SNI servername is required");
  });

  it("rejects an invalid timeout", () => {
    expect(() =>
      probeTls({ ...validOptions, timeoutMs: 0 }),
    ).toThrow("Invalid timeout");
  });
});

describe("probeTls cancellation", () => {
  it("does not open a TCP connection when already aborted", async () => {
    let connectionCount = 0;

    const server = createServer(() => {
      connectionCount++;
    });

    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });

    try {
      const address = server.address();

      if (!address || typeof address === "string") {
        throw new Error("Could not determine test server port");
      }

      const controller = new AbortController();
      controller.abort();

      const result = await probeTls({
        ip: "127.0.0.1",
        port: address.port,
        servername: "localhost",
        signal: controller.signal,
      });

      expect(result.status).toBe("cancelled");
      expect(connectionCount).toBe(0);
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((error) => {
          if (error) reject(error);
          else resolve();
        });
      });
    }
  });

  it("closes the active TCP connection when aborted", async () => {
    let acceptedSocket: Socket | undefined;

    let resolveConnection!: () => void;
    let resolvePeerClosed!: () => void;

    const connectionAccepted = new Promise<void>((resolve) => {
      resolveConnection = resolve;
    });

    const peerClosed = new Promise<void>((resolve) => {
      resolvePeerClosed = resolve;
    });

    const server = createServer((socket) => {
      acceptedSocket = socket;

      socket.once("close", () => {
        resolvePeerClosed();
      });

      // Consume incoming TLS handshake data so the socket
      // can observe the client's FIN when the connection closes.
      socket.resume();

      resolveConnection();
    });

    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });

    try {
      const address = server.address();

      if (!address || typeof address === "string") {
        throw new Error("Could not determine test server port");
      }

      const controller = new AbortController();

      const resultPromise = probeTls({
        ip: "127.0.0.1",
        port: address.port,
        servername: "localhost",
        timeoutMs: 10000,
        signal: controller.signal,
      });

      await connectionAccepted;

      controller.abort();

      const result = await resultPromise;

      expect(result.status).toBe("cancelled");

      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new Error("Server did not observe TCP connection close"));
        }, 3000);

        peerClosed.then(() => {
          clearTimeout(timer);
          resolve();
        });
      });

      expect(acceptedSocket?.closed).toBe(true);
    } finally {
      acceptedSocket?.destroy();

      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    }
  }, 10000);
});
