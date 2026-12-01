import { createHash } from "node:crypto";
import {
  access,
  mkdir,
  readFile,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import net from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";

import {
  open,
  type CountryResponse,
  type Reader,
} from "maxmind";

type IpFamily = "ipv4" | "ipv6";

const IP_FAMILIES: IpFamily[] = ["ipv4", "ipv6"];

const DATABASES = {
  ipv4: {
    fileName: "server-country-ipv4.mmdb",
    url: "https://github.com/sapics/ip-location-db/releases/download/latest/server-country-ipv4.mmdb",
  },
  ipv6: {
    fileName: "server-country-ipv6.mmdb",
    url: "https://github.com/sapics/ip-location-db/releases/download/latest/server-country-ipv6.mmdb",
  },
} satisfies Record<IpFamily, { fileName: string; url: string }>;

const REFRESH_INTERVAL_MS = 24 * 60 * 60 * 1000;
const CHECKSUM_TIMEOUT_MS = 15_000;
const DATABASE_TIMEOUT_MS = 45_000;
const MAX_DATABASE_BYTES = 64 * 1024 * 1024;

function resolveDataDirectory(): string {
  const customDirectory = process.env.NEXCFSCANNER_DATA_DIR;

  if (customDirectory) {
    return join(customDirectory, "geoip");
  }

  if (process.env.LOCALAPPDATA) {
    return join(process.env.LOCALAPPDATA, "NexCFScanner", "geoip");
  }

  if (process.env.XDG_DATA_HOME) {
    return join(process.env.XDG_DATA_HOME, "nexcfscanner", "geoip");
  }

  if (process.platform === "darwin") {
    return join(
      homedir(),
      "Library",
      "Application Support",
      "NexCFScanner",
      "geoip",
    );
  }

  return join(
    homedir(),
    ".local",
    "share",
    "nexcfscanner",
    "geoip",
  );
}

const DATA_DIRECTORY = resolveDataDirectory();

const readers: Record<IpFamily, Reader<CountryResponse> | null> = {
  ipv4: null,
  ipv6: null,
};

const refreshInProgress = new Set<IpFamily>();

let initializationPromise: Promise<void> | null = null;

function getDatabasePath(family: IpFamily): string {
  return join(DATA_DIRECTORY, DATABASES[family].fileName);
}

function getChecksumPath(family: IpFamily): string {
  return `${getDatabasePath(family)}.last-checked`;
}

function getChecksumUrl(family: IpFamily): string {
  return DATABASES[family].url.replace(
    "/download/latest/",
    "/download/checksum/",
  ) + ".sha256";
}

async function fileExists(path: string): Promise<boolean> {
  try {
    await access(path);
    return true;
  } catch {
    return false;
  }
}

function sha256(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function fetchText(
  url: string,
  timeoutMs: number,
): Promise<string> {
  const response = await fetch(url, {
    signal: AbortSignal.timeout(timeoutMs),
    headers: {
      "User-Agent": "NexCFScanner/0.1.0",
    },
  });

  if (!response.ok) {
    throw new Error(`HTTP ${response.status} while requesting ${url}`);
  }

  return response.text();
}

async function getExpectedChecksum(family: IpFamily): Promise<string> {
  const content = await fetchText(
    getChecksumUrl(family),
    CHECKSUM_TIMEOUT_MS,
  );

  const match = /\b([a-f0-9]{64})\b/i.exec(content);

  if (!match) {
    throw new Error(`Invalid SHA-256 checksum for ${family}`);
  }

  return match[1].toLowerCase();
}

async function readLastCheckTime(
  family: IpFamily,
): Promise<number | null> {
  try {
    const content = await readFile(getChecksumPath(family), "utf8");
    const timestamp = Number(content.trim());

    return Number.isSafeInteger(timestamp) && timestamp > 0
      ? timestamp
      : null;
  } catch {
    return null;
  }
}

async function markChecked(family: IpFamily): Promise<void> {
  await writeFile(
    getChecksumPath(family),
    String(Date.now()),
    "utf8",
  );
}

async function replaceDatabaseFile(
  temporaryPath: string,
  databasePath: string,
): Promise<void> {
  const backupPath = `${databasePath}.bak`;

  if (!(await fileExists(databasePath))) {
    await rename(temporaryPath, databasePath);
    return;
  }

  await rm(backupPath, { force: true });
  await rename(databasePath, backupPath);

  try {
    await rename(temporaryPath, databasePath);
  } catch (replacementError) {
    try {
      await rename(backupPath, databasePath);
    } catch (restoreError) {
      throw new AggregateError(
        [replacementError, restoreError],
        "Database replacement failed and the previous database could not be restored.",
      );
    }

    throw replacementError;
  }

  await rm(backupPath, { force: true }).catch((error: unknown) => {
    console.warn(
      "[GeoIP] Could not remove the previous database backup:",
      errorMessage(error),
    );
  });
}

async function recoverDatabaseFile(databasePath: string): Promise<void> {
  const backupPath = `${databasePath}.bak`;
  const databaseExists = await fileExists(databasePath);
  const backupExists = await fileExists(backupPath);

  if (!databaseExists && backupExists) {
    await rename(backupPath, databasePath);
    console.warn("[GeoIP] Restored database from backup.");
    return;
  }

  if (databaseExists && backupExists) {
    await rm(backupPath, { force: true }).catch((error: unknown) => {
      console.warn(
        "[GeoIP] Could not remove stale database backup:",
        errorMessage(error),
      );
    });
  }
}

async function refreshDatabase(family: IpFamily): Promise<void> {
  const expectedChecksum = await getExpectedChecksum(family);
  const databasePath = getDatabasePath(family);

  if (await fileExists(databasePath)) {
    const localDatabase = await readFile(databasePath);

    if (sha256(localDatabase) === expectedChecksum) {
      if (!readers[family]) {
        readers[family] = await open<CountryResponse>(databasePath);
      }

      await markChecked(family);
      console.log(`[GeoIP] ${family} database is up to date.`);
      return;
    }
  }

  console.log(`[GeoIP] Downloading ${family} country database...`);

  const response = await fetch(DATABASES[family].url, {
    signal: AbortSignal.timeout(DATABASE_TIMEOUT_MS),
    headers: {
      "User-Agent": "NexCFScanner/0.1.0",
    },
  });

  if (!response.ok) {
    throw new Error(
      `${family} database download failed: HTTP ${response.status}`,
    );
  }

  const contentLength = Number(response.headers.get("content-length"));

  if (
    Number.isFinite(contentLength) &&
    contentLength > MAX_DATABASE_BYTES
  ) {
    throw new Error(`${family} database exceeds the size limit`);
  }

  const database = Buffer.from(await response.arrayBuffer());

  if (database.length === 0 || database.length > MAX_DATABASE_BYTES) {
    throw new Error(`${family} database has an invalid size`);
  }

  if (sha256(database) !== expectedChecksum) {
    throw new Error(`${family} database SHA-256 verification failed`);
  }

  const temporaryPath = `${databasePath}.${process.pid}.tmp`;

  try {
    await writeFile(temporaryPath, database);

    // Validate the downloaded MMDB before replacing the current database.
    const validatedReader = await open<CountryResponse>(temporaryPath);

    await replaceDatabaseFile(temporaryPath, databasePath);

    readers[family] = validatedReader;

    await markChecked(family);

    console.log(`[GeoIP] ${family} database downloaded and verified.`);
  } finally {
    await rm(temporaryPath, { force: true }).catch(() => undefined);
  }
}

async function refreshDatabaseSafely(family: IpFamily): Promise<void> {
  if (refreshInProgress.has(family)) return;

  refreshInProgress.add(family);

  try {
    await refreshDatabase(family);
  } catch (error) {
    console.warn(
      `[GeoIP] ${family} database refresh failed:`,
      errorMessage(error),
    );
  } finally {
    refreshInProgress.delete(family);
  }
}

async function initialize(): Promise<void> {
  try {
    await mkdir(DATA_DIRECTORY, { recursive: true });

    for (const family of IP_FAMILIES) {
      const databasePath = getDatabasePath(family);

      await recoverDatabaseFile(databasePath);

      if (await fileExists(databasePath)) {
        try {
          readers[family] = await open<CountryResponse>(databasePath);
          console.log(`[GeoIP] Local ${family} database loaded.`);
        } catch (error) {
          console.warn(
            `[GeoIP] Existing ${family} database could not be loaded:`,
            errorMessage(error),
          );
        }
      }

      const lastChecked = await readLastCheckTime(family);

      const refreshDue =
        !readers[family] ||
        lastChecked === null ||
        Date.now() - lastChecked >= REFRESH_INTERVAL_MS;

      if (refreshDue) {
        // Do not block Local Engine startup while updating the database.
        void refreshDatabaseSafely(family);
      } else {
        console.log(`[GeoIP] ${family} database refresh is not due yet.`);
      }
    }

    const refreshTimer = setInterval(() => {
      for (const family of IP_FAMILIES) {
        void refreshDatabaseSafely(family);
      }
    }, REFRESH_INTERVAL_MS);

    refreshTimer.unref();
  } catch (error) {
    console.warn(
      "[GeoIP] Initialization failed:",
      errorMessage(error),
    );
  }
}

export function initializeGeoIp(): Promise<void> {
  initializationPromise ??= initialize();
  return initializationPromise;
}

export function lookupCountryCode(ip: string): string | null {
  const version = net.isIP(ip);

  if (version === 0) return null;

  const family: IpFamily = version === 4 ? "ipv4" : "ipv6";
  const activeReader = readers[family];

  if (!activeReader) return null;

  try {
    const countryCode = activeReader.get(ip)?.country?.iso_code;

    if (!countryCode || !/^[a-z]{2}$/i.test(countryCode)) {
      return null;
    }

    return countryCode.toUpperCase();
  } catch {
    return null;
  }
}