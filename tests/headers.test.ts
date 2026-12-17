import { expect, test } from "vitest";
import {
  appOrigin,
  decodeBase64url,
  encodeBase64url,
  HttpError,
  requireType,
  sameOrigin,
  secure,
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
