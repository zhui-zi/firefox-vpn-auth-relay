const HOST = "vpn.mozilla.org";
const MAX_HEADER = 16 * 1024;
const MAX_BODY = 256 * 1024;
const MAX_WIRE = 512 * 1024;
const TIMEOUT_MS = 15000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

class ByteReader {
  constructor(stream) {
    this.reader = stream.getReader();
    this.buffer = new Uint8Array();
    this.total = 0;
    this.eof = false;
  }

  async fill() {
    if (this.eof) return false;
    const { done, value } = await this.reader.read();
    if (done) { this.eof = true; return false; }
    this.total += value.length;
    if (this.total > MAX_WIRE) throw new Error("Response too large");
    const combined = new Uint8Array(this.buffer.length + value.length);
    combined.set(this.buffer);
    combined.set(value, this.buffer.length);
    this.buffer = combined;
    return true;
  }

  async line(limit = MAX_HEADER) {
    while (true) {
      for (let i = 0; i + 1 < this.buffer.length; i++) {
        if (this.buffer[i] === 13 && this.buffer[i + 1] === 10) {
          if (i > limit) throw new Error("Line too large");
          const line = decoder.decode(this.buffer.subarray(0, i));
          this.buffer = this.buffer.subarray(i + 2);
          return line;
        }
      }
      if (this.buffer.length > limit + 1) throw new Error("Line too large");
      if (!await this.fill()) throw new Error("Truncated response");
    }
  }

  async bytes(length) {
    if (!Number.isSafeInteger(length) || length < 0 || length > MAX_BODY) {
      throw new Error("Invalid body length");
    }
    while (this.buffer.length < length) {
      if (!await this.fill()) throw new Error("Truncated body");
    }
    const result = this.buffer.slice(0, length);
    this.buffer = this.buffer.subarray(length);
    return result;
  }
}

function join(chunks, length) {
  const body = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { body.set(chunk, offset); offset += chunk.length; }
  return body;
}

export async function readHttpResponse(stream, method) {
  const reader = new ByteReader(stream);
  try {
    let status, headers;
    let headerBytes = 0;
    for (let responses = 0; responses < 5; responses++) {
      const statusLine = await reader.line();
      headerBytes += statusLine.length + 2;
      const match = /^HTTP\/1\.[01] ([1-5]\d\d)(?: [\x20-\x7e]*)?$/.exec(statusLine);
      if (!match) throw new Error("Invalid status line");
      status = Number(match[1]);
      headers = new Headers();
      while (true) {
        const line = await reader.line();
        headerBytes += line.length + 2;
        if (headerBytes > MAX_HEADER) throw new Error("Headers too large");
        if (!line) break;
        const field = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([^\x00-\x08\x0a-\x1f\x7f]*)$/.exec(line);
        if (!field) throw new Error("Invalid header");
        const name = field[1].toLowerCase();
        if (["content-length", "transfer-encoding"].includes(name) && headers.has(name)) {
          throw new Error("Ambiguous framing");
        }
        headers.append(name, field[2].trim());
      }
      if (status === 101) throw new Error("Upgrade unsupported");
      if (status >= 200) break;
    }
    if (status < 200) throw new Error("Missing final response");
    if (method === "HEAD" || [204, 205, 304].includes(status)) {
      return { status, headers, body: null };
    }
    if (headers.has("content-encoding") && headers.get("content-encoding") !== "identity") {
      throw new Error("Unexpected content encoding");
    }
    const transfer = headers.get("transfer-encoding");
    const length = headers.get("content-length");
    if (transfer && length) throw new Error("Ambiguous framing");
    if (transfer) {
      if (transfer.toLowerCase() !== "chunked") throw new Error("Unsupported transfer encoding");
      const chunks = [];
      let total = 0;
      while (true) {
        const sizeLine = await reader.line(1024);
        const sizeMatch = /^([0-9A-Fa-f]+)(?:;[\x20-\x7e]*)?$/.exec(sizeLine);
        if (!sizeMatch) throw new Error("Invalid chunk size");
        const size = Number.parseInt(sizeMatch[1], 16);
        if (!Number.isSafeInteger(size) || total + size > MAX_BODY) throw new Error("Body too large");
        if (size === 0) {
          let trailers = 0;
          while (true) {
            const line = await reader.line();
            trailers += line.length + 2;
            if (trailers > MAX_HEADER) throw new Error("Trailers too large");
            if (!line) break;
          }
          break;
        }
        chunks.push(await reader.bytes(size));
        total += size;
        const terminator = await reader.bytes(2);
        if (terminator[0] !== 13 || terminator[1] !== 10) throw new Error("Invalid chunk terminator");
      }
      return { status, headers, body: join(chunks, total) };
    }
    if (length !== null) {
      if (!/^\d+$/.test(length)) throw new Error("Invalid content length");
      return { status, headers, body: await reader.bytes(Number(length)) };
    }
    const chunks = [];
    let total = 0;
    do {
      if (reader.buffer.length) {
        const chunk = reader.buffer.slice();
        chunks.push(chunk);
        total += chunk.length;
        if (total > MAX_BODY) throw new Error("Body too large");
        reader.buffer = new Uint8Array();
      }
    } while (await reader.fill());
    return { status, headers, body: join(chunks, total) };
  } finally {
    await reader.reader.cancel().catch(() => {});
    reader.reader.releaseLock();
  }
}

export async function requestGuardian(request, connect, timeoutMs = TIMEOUT_MS) {
  let socket, timer;
  const operation = (async () => {
    socket = connect({ hostname: HOST, port: 443 }, { secureTransport: "on" });
    socket.closed.catch(() => {});
    await socket.opened;
    const writer = socket.writable.getWriter();
    try {
      // Raw TLS avoids forwarding Cloudflare visitor-IP headers to Guardian.
      const message = `${request.method} ${request.path} HTTP/1.1\r\n` +
        `Host: ${HOST}\r\nAuthorization: ${request.authorization}\r\n` +
        "Accept: application/json\r\nAccept-Encoding: identity\r\n" +
        "Content-Type: application/json\r\nConnection: close\r\n" +
        (request.method === "POST" ? "Content-Length: 0\r\n" : "") + "\r\n";
      await writer.write(encoder.encode(message));
    } finally { writer.releaseLock(); }
    return await readHttpResponse(socket.readable, request.method);
  })();
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(Object.assign(new Error("Upstream timeout"), { code: "timeout" })), timeoutMs);
  });
  try {
    return await Promise.race([operation, deadline]);
  } finally {
    clearTimeout(timer);
    await socket?.close().catch(() => {});
  }
}
