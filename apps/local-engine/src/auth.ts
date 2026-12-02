import { timingSafeEqual } from "node:crypto";

export interface AuthHeaders {
  authorization?: string;
  cookie?: string;
}

export interface AuthConfig {
  isProduction: boolean;
  token: string;
  sessionToken: string;
}

function readSessionCookie(
  cookieHeader: string | undefined,
): string | null {
  if (!cookieHeader) return null;

  for (const part of cookieHeader.split(";")) {
    const separator = part.indexOf("=");

    if (separator < 0) continue;

    const name = part.slice(0, separator).trim();

    if (name === "nexcfscanner_session") {
      return part.slice(separator + 1).trim();
    }
  }

  return null;
}

export function isAuthorized(
  headers: AuthHeaders,
  config: AuthConfig,
): boolean {
  let suppliedTokenValue: string | null = null;

  if (config.isProduction) {
    suppliedTokenValue = readSessionCookie(headers.cookie);
  } else {
    const authorization = headers.authorization;

    if (authorization?.startsWith("Bearer ")) {
      suppliedTokenValue = authorization.slice(7);
    }
  }

  if (suppliedTokenValue === null) return false;

  const expectedTokenValue = config.isProduction
    ? config.sessionToken
    : config.token;

  const suppliedToken = Buffer.from(suppliedTokenValue, "utf8");
  const expectedToken = Buffer.from(expectedTokenValue, "utf8");

  return (
    suppliedToken.length === expectedToken.length &&
    timingSafeEqual(suppliedToken, expectedToken)
  );
}