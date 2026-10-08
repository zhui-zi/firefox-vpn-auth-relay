import test from "node:test";
import assert from "node:assert/strict";
import { readHttpResponse, requestGuardian } from "../src/transport.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
function stream(text, size = 7) {
  const bytes = encoder.encode(text);
  let offset = 0;
  return new ReadableStream({ pull(controller) {
    if (offset >= bytes.length) return controller.close();
    controller.enqueue(bytes.slice(offset, offset + size));
    offset += size;
  } });
}

test("parses fragmented content-length, chunked and EOF bodies", async () => {
  for (const response of [
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;ext=value\r\n{\r\n1\r\n}\r\n0\r\nX-Trailer: ignored\r\n\r\n",
    "HTTP/1.0 200 OK\r\n\r\n{}",
    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
  ]) {
    const result = await readHttpResponse(stream(response), "GET");
    assert.equal(result.status, 200);
    assert.equal(decoder.decode(result.body), "{}");
  }
});

test("HEAD does not await a body declared by content-length", async () => {
  const result = await readHttpResponse(stream("HTTP/1.1 200 OK\r\nContent-Length: 500\r\nX-Quota-Remaining: 100\r\n\r\n"), "HEAD");
  assert.equal(result.body, null);
  assert.equal(result.headers.get("x-quota-remaining"), "100");
});

test("rejects truncated, oversized, compressed and ambiguous responses", async () => {
  for (const response of [
    "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}",
    "HTTP/1.1 200 OK\r\nContent-Length: 262145\r\n\r\n",
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n{}",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\naXX",
    "HTTP/1.1 200 OK\r\nBad header\r\n\r\n",
    "HTTP/1.1 101 Switching Protocols\r\n\r\n",
    `HTTP/1.1 200 OK\r\nX-Large: ${"x".repeat(16384)}\r\n\r\n`,
  ]) {
    await assert.rejects(readHttpResponse(stream(response, 256), "GET"));
  }
});

test("fixed TLS destination, minimal headers and socket cleanup", async () => {
  let message, closed = false;
  const connect = (address, options) => {
    assert.deepEqual(address, { hostname: "vpn.mozilla.org", port: 443 });
    assert.deepEqual(options, { secureTransport: "on" });
    return {
      opened: Promise.resolve({}), closed: Promise.resolve(),
      writable: new WritableStream({ write(bytes) { message = decoder.decode(bytes); } }),
      readable: stream("HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\n{}"),
      close: async () => { closed = true; },
    };
  };
  const result = await requestGuardian({ method: "POST", path: "/api/v1/fpn/activate", authorization: "Bearer test-token" }, connect);
  assert.equal(result.status, 401);
  assert.match(message, /^POST \/api\/v1\/fpn\/activate HTTP\/1.1\r\n/);
  assert.match(message, /Content-Length: 0\r\n/);
  assert.doesNotMatch(message, /CF-Connecting-IP|Forwarded|Cookie/i);
  assert.equal(closed, true);
});

test("deadline closes a stalled connection", async () => {
  let closed = false;
  const connect = () => ({
    opened: new Promise(() => {}), closed: Promise.resolve(),
    close: async () => { closed = true; },
  });
  await assert.rejects(requestGuardian({ method: "GET", path: "/api/v1/fpn/token", authorization: "Bearer test-token" }, connect, 10), { code: "timeout" });
  assert.equal(closed, true);
});
