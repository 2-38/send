import { expect, test } from "vitest";
import { secure } from "../src/worker/security";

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
