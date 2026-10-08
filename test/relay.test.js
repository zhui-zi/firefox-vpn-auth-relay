import test from "node:test";
import assert from "node:assert/strict";
import { createHandler } from "../src/relay.js";

const env = { RATE_LIMITER: { limit: async () => ({ success: true }) } };
const auth = { authorization: "Bearer test-token" };
const makeRequest = (path, options = {}) => new Request(`https://relay.example${path}`, {
  headers: auth, ...options,
});

test("rejects arbitrary destinations, query strings, methods and missing tokens", async () => {
  const handler = createHandler(() => { throw new Error("Unexpected upstream call"); });
  for (const path of ["/", "/api/v1/fpn/auth", "/https://example.com", "/api/v1/fpn/token?url=https://example.com"]) {
    assert.equal((await handler(makeRequest(path), env)).status, 404);
  }
  assert.equal((await handler(makeRequest("/api/v1/fpn/token", { method: "POST" }), env)).status, 405);
  assert.equal((await handler(makeRequest("/api/v1/fpn/token", { headers: {} }), env)).status, 401);
  assert.equal((await handler(makeRequest("/api/v1/fpn/token", { headers: { authorization: "Bearer invalid token" } }), env)).status, 401);
});

test("forwards only the fixed request fields and preserves quota headers", async () => {
  let forwarded;
  const handler = createHandler(async request => {
    forwarded = request;
    return { status: 200, body: new TextEncoder().encode('{"token":"signed"}'), headers: new Headers({
      "content-type": "application/json", "x-quota-limit": "50000",
      "x-quota-remaining": "1234", "x-quota-reset": "2026-11-01T00:00:00Z",
      "set-cookie": "private=secret", "location": "https://other.example/",
    }) };
  });
  const response = await handler(makeRequest("/api/v1/fpn/token", { headers: {
    ...auth, "cf-connecting-ip": "192.0.2.1", "x-forwarded-for": "192.0.2.1", cookie: "account=private",
  } }), env);
  assert.deepEqual(forwarded, { method: "GET", path: "/api/v1/fpn/token", authorization: "Bearer test-token" });
  assert.equal(response.headers.get("x-quota-remaining"), "1234");
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("set-cookie"), null);
  assert.equal(response.headers.get("location"), null);
  assert.equal(await response.text(), '{"token":"signed"}');
});

test("preserves upstream account, quota and regional rejection statuses", async () => {
  for (const status of [400, 401, 403, 429, 451, 503]) {
    const handler = createHandler(async () => ({ status, body: "upstream error", headers: new Headers({ "retry-after": "45" }) }));
    const response = await handler(makeRequest("/api/v1/fpn/status"), env);
    assert.equal(response.status, status);
    assert.equal(response.headers.get("retry-after"), "45");
    assert.equal(await response.text(), "upstream error");
  }
});

test("HEAD returns quota headers with no body", async () => {
  const handler = createHandler(async () => ({ status: 200, body: "unexpected", headers: new Headers({ "x-quota-unlimited": "true" }) }));
  const response = await handler(makeRequest("/api/v1/fpn/token", { method: "HEAD" }), env);
  assert.equal(response.headers.get("x-quota-unlimited"), "true");
  assert.equal(await response.text(), "");
});

test("activation accepts an empty stream and rejects nonempty input", async () => {
  let calls = 0;
  const handler = createHandler(async () => { calls++; return { status: 200, body: "{}", headers: new Headers() }; });
  const empty = new ReadableStream({ start(controller) { controller.close(); } });
  assert.equal((await handler(makeRequest("/api/v1/fpn/activate", { method: "POST", body: empty, duplex: "half" }), env)).status, 200);
  assert.equal((await handler(makeRequest("/api/v1/fpn/activate", { method: "POST", body: "{}" }), env)).status, 400);
  assert.equal(calls, 1);
});

test("rate limiting and binding failure prevent upstream calls", async () => {
  const handler = createHandler(() => { throw new Error("Unexpected upstream call"); });
  assert.equal((await handler(makeRequest("/api/v1/fpn/token"), { RATE_LIMITER: { limit: async () => ({ success: false }) } })).status, 429);
  assert.equal((await handler(makeRequest("/api/v1/fpn/token"), {})).status, 503);
});

test("transport failure never exposes tokens or exception details", async () => {
  for (const code of [undefined, "timeout"]) {
    const handler = createHandler(() => { throw Object.assign(new Error("Bearer test-token"), { code }); });
    const response = await handler(makeRequest("/api/v1/fpn/token"), env);
    assert.equal(response.status, code ? 504 : 502);
    assert.doesNotMatch(await response.text(), /test-token/);
  }
});
