import { expect, test } from "vitest";
import {
  appOrigin,
  decodeBase64url,
  encodeBase64url,
  HttpError,
  rateIdentity,
  requireType,
  sameOrigin,
  secure,
  uploadsEnabled,
} from "../src/worker/security";

test("secure responses opt out of CDN transformations and automatic analytics injection", () => {
  const response = secure(new Response("encrypted delivery"));
  expect(response.headers.get("Cache-Control")).toBe("no-store, no-transform");
  expect(response.headers.get("Referrer-Policy")).toBe("no-referrer");
  expect(response.headers.get("Content-Security-Policy")).not.toContain("unsafe-inline");
});

test("secure removes inherited cross-origin permissions without losing the error response", async () => {
  const response = secure(
    new Response("unavailable", {
      status: 410,
      headers: {
        "Access-Control-Allow-Origin": "https://example.org",
        "Access-Control-Allow-Credentials": "true",
      },
    }),
  );
  expect(response.headers.has("Access-Control-Allow-Origin")).toBe(false);
  expect(response.headers.has("Access-Control-Allow-Credentials")).toBe(false);
  expect(response.status).toBe(410);
  expect(await response.text()).toBe("unavailable");
});

test("appOrigin accepts HTTPS and loopback HTTP only, rejecting paths, credentials, and remote HTTP", () => {
  expect(appOrigin({ APP_ORIGIN: "https://send.2-38.com" } as Env).origin).toBe(
    "https://send.2-38.com",
  );
  expect(appOrigin({ APP_ORIGIN: "http://127.0.0.1:8787" } as Env).origin).toBe(
    "http://127.0.0.1:8787",
  );
  for (const invalid of [
    "",
    "http://send.2-38.com",
    "https://send.2-38.com/",
    "https://user:pass@send.2-38.com",
    "javascript:alert(1)",
  ]) {
    expect(() => appOrigin({ APP_ORIGIN: invalid } as Env)).toThrow(HttpError);
  }
});

test("sameOrigin blocks cross-site requests and mutating requests without a matching Origin", () => {
  const env = { APP_ORIGIN: "https://send.2-38.com" } as Env;
  const okPost = new Request("https://send.2-38.com/api/transfers", {
    method: "POST",
    headers: { Origin: "https://send.2-38.com", "Sec-Fetch-Site": "same-origin" },
  });
  expect(sameOrigin(okPost, env).pathname).toBe("/api/transfers");

  for (const bad of [
    new Request("https://send.2-38.com/api/transfers", { method: "POST" }),
    new Request("https://send.2-38.com/api/transfers", {
      method: "POST",
      headers: { Origin: "https://evil.example" },
    }),
    new Request("https://send.2-38.com/api/transfers", {
      method: "GET",
      headers: { "Sec-Fetch-Site": "cross-site" },
    }),
    new Request("https://send.2-38.com/api/transfers", {
      method: "DELETE",
      headers: { Origin: "https://send.2-38.com", Host: "evil.example" },
    }),
  ]) {
    expect(() => sameOrigin(bad, env)).toThrow(HttpError);
  }
});

test("decodeBase64url enforces canonical unpadded encoding and exact byte lengths", () => {
  const sample = new Uint8Array([0, 1, 2, 254, 255]);
  const encoded = encodeBase64url(sample);
  expect(decodeBase64url(encoded, 5)).toEqual(sample);
  expect(decodeBase64url(encoded, 4)).toBeNull();
  expect(decodeBase64url(`${encoded}=`)).toBeNull();
  // Non-canonical trailing bits: "AB" decodes to [0x00] whose canonical encoding is "AA".
  expect(decodeBase64url("AA", 1)).toEqual(new Uint8Array([0]));
  expect(decodeBase64url("AB", 1)).toBeNull();
  expect(decodeBase64url("A")).toBeNull();
});

test("requireType accepts exact JSON/chunk media types and rejects mismatches with 415", () => {
  expect(() =>
    requireType(
      new Request("https://send.2-38.com/api/transfers", {
        headers: { "Content-Type": "application/json; charset=UTF-8" },
      }),
      "json",
    ),
  ).not.toThrow();
  expect(() =>
    requireType(
      new Request("https://send.2-38.com/api/transfers", {
        headers: { "Content-Type": "application/octet-stream" },
      }),
      "chunk",
    ),
  ).not.toThrow();
  expect(() =>
    requireType(
      new Request("https://send.2-38.com/api/transfers", {
        headers: { "Content-Type": "text/plain" },
      }),
      "json",
    ),
  ).toThrow(new HttpError(415, "unsupported_media_type"));
});

test("uploadsEnabled enforces the 32-char rate-limit secret and positive-integer cap gates", () => {
  const validEnv = {
    APP_ORIGIN: "https://send.2-38.com",
    UPLOADS_ENABLED: "true",
    RATE_LIMIT_SECRET: "s".repeat(32),
    GLOBAL_BYTE_CAP: "1000000",
    IP_CREATE_LIMIT: "5",
    GLOBAL_CREATE_LIMIT: "100",
  } as Env;

  expect(uploadsEnabled(validEnv)).toBe(true);
  for (const patch of [
    { UPLOADS_ENABLED: "TRUE" },
    { RATE_LIMIT_SECRET: "s".repeat(31) },
    { GLOBAL_BYTE_CAP: "0100" },
    { IP_CREATE_LIMIT: "0" },
    { GLOBAL_CREATE_LIMIT: "9007199254740992" },
    { APP_ORIGIN: "http://send.2-38.com" },
  ]) {
    expect(uploadsEnabled({ ...validEnv, ...patch } as Env)).toBe(false);
  }
});

test("rateIdentity rotates daily IP HMACs across UTC midnight and enforces CF-Connecting-IP bounds", async () => {
  const env = {
    APP_ORIGIN: "https://send.2-38.com",
    UPLOADS_ENABLED: "true",
    RATE_LIMIT_SECRET: "s".repeat(32),
    GLOBAL_BYTE_CAP: "1000000",
    IP_CREATE_LIMIT: "5",
    GLOBAL_CREATE_LIMIT: "100",
  } as Env;
  const ipv4Request = new Request("https://send.2-38.com/api/transfers", {
    method: "POST",
    headers: { "CF-Connecting-IP": "198.51.100.42" },
  });

  const beforeWindow = await rateIdentity(
    ipv4Request,
    env,
    Date.UTC(2026, 11, 20, 23, 49, 59, 999),
  );
  const nextWindow = await rateIdentity(ipv4Request, env, Date.UTC(2026, 11, 20, 23, 50, 0, 0));
  const nextDay = await rateIdentity(ipv4Request, env, Date.UTC(2026, 11, 21, 0, 0, 0, 0));

  expect(beforeWindow.dayKey).toBe("day:2026-12-20");
  expect(beforeWindow.ipExpires).toBe(Date.UTC(2026, 11, 20, 23, 50, 0, 0));
  expect(beforeWindow.dayExpires).toBe(Date.UTC(2026, 11, 21, 0, 0, 0, 0));
  expect(nextWindow.dayKey).toBe("day:2026-12-20");
  expect(nextWindow.ipExpires).toBe(Date.UTC(2026, 11, 21, 0, 0, 0, 0));
  expect(nextWindow.ipKey).not.toBe(beforeWindow.ipKey);
  expect(beforeWindow.ipKey.split(":")[2]).toBe(nextWindow.ipKey.split(":")[2]);

  expect(nextDay.dayKey).toBe("day:2026-12-21");
  expect(nextDay.dayExpires).toBe(Date.UTC(2026, 11, 22, 0, 0, 0, 0));
  expect(nextDay.ipKey.split(":")[2]).not.toBe(nextWindow.ipKey.split(":")[2]);
  expect(nextDay.ipKey).not.toContain("198.51.100.42");

  const maxIpv6 = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
  expect(maxIpv6).toHaveLength(45);
  const ipv6Identity = await rateIdentity(
    new Request("https://send.2-38.com/api/transfers", {
      method: "POST",
      headers: { "CF-Connecting-IP": maxIpv6 },
    }),
    env,
    Date.UTC(2026, 11, 20, 0, 0, 0, 0),
  );
  expect(ipv6Identity.ipKey).not.toContain(maxIpv6);

  for (const badIp of [`${maxIpv6}1`, "198.51.100.42, 10.0.0.1", "203.0.113.1:443/24"]) {
    await expect(
      rateIdentity(
        new Request("https://send.2-38.com/api/transfers", {
          method: "POST",
          headers: { "CF-Connecting-IP": badIp },
        }),
        env,
        Date.UTC(2026, 11, 20, 0, 0, 0, 0),
      ),
    ).rejects.toMatchObject({ status: 503, code: "unavailable" });
  }
});
