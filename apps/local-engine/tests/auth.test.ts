import {
  describe,
  expect,
  it,
} from "vitest";

import {
  isAuthorized,
  type AuthConfig,
} from "../src/auth.js";

const DEVELOPMENT_TOKEN = "development-token-123";
const SESSION_TOKEN = "production-session-token-456";

const productionConfig: AuthConfig = {
  isProduction: true,
  token: DEVELOPMENT_TOKEN,
  sessionToken: SESSION_TOKEN,
};

const developmentConfig: AuthConfig = {
  isProduction: false,
  token: DEVELOPMENT_TOKEN,
  sessionToken: SESSION_TOKEN,
};

describe("Production authentication", () => {
  it("accepts a valid session cookie", () => {
    expect(
      isAuthorized(
        {
          cookie: `theme=dark; nexcfscanner_session=${SESSION_TOKEN}; language=fa`,
        },
        productionConfig,
      ),
    ).toBe(true);
  });

  it("rejects an invalid session cookie", () => {
    expect(
      isAuthorized(
        {
          cookie: "nexcfscanner_session=invalid-session",
        },
        productionConfig,
      ),
    ).toBe(false);
  });

  it("rejects a development Bearer token", () => {
    expect(
      isAuthorized(
        {
          authorization: `Bearer ${DEVELOPMENT_TOKEN}`,
        },
        productionConfig,
      ),
    ).toBe(false);
  });

  it("rejects requests without a session cookie", () => {
    expect(
      isAuthorized({}, productionConfig),
    ).toBe(false);
  });

  it("rejects an empty session cookie", () => {
    expect(
      isAuthorized(
        {
          cookie: "nexcfscanner_session=",
        },
        productionConfig,
      ),
    ).toBe(false);
  });
});

describe("Development authentication", () => {
  it("accepts a valid Bearer token", () => {
    expect(
      isAuthorized(
        {
          authorization: `Bearer ${DEVELOPMENT_TOKEN}`,
        },
        developmentConfig,
      ),
    ).toBe(true);
  });

  it("rejects a production session cookie", () => {
    expect(
      isAuthorized(
        {
          cookie: `nexcfscanner_session=${SESSION_TOKEN}`,
        },
        developmentConfig,
      ),
    ).toBe(false);
  });

  it("rejects an invalid Bearer token", () => {
    expect(
      isAuthorized(
        {
          authorization: "Bearer invalid-token",
        },
        developmentConfig,
      ),
    ).toBe(false);
  });
});