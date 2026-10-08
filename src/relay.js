const ROUTES = new Map([
  ["/api/v1/fpn/token", new Set(["GET", "HEAD"])],
  ["/api/v1/fpn/status", new Set(["GET"])],
  ["/api/v1/fpn/activate", new Set(["POST"])],
]);

const RESPONSE_HEADERS = [
  "content-type", "retry-after", "x-quota-unlimited", "x-quota-limit",
  "x-quota-remaining", "x-quota-reset",
];

function errorResponse(status, code, method, extra = {}) {
  return new Response(method === "HEAD" ? null : JSON.stringify({ error: code }), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...extra },
  });
}

async function hasBody(request) {
  if (!request.body) return false;
  const reader = request.body.getReader();
  let timer;
  try {
    return await Promise.race([
      (async () => {
        while (true) {
          const { value, done } = await reader.read();
          if (done) return false;
          if (value.length) return true;
        }
      })(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("Request body timeout")), 3000);
      }),
    ]);
  } finally {
    clearTimeout(timer);
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export function createHandler(upstream) {
  return async function handle(request, env) {
    const url = new URL(request.url);
    const methods = ROUTES.get(url.pathname);
    if (!methods || url.search) {
      return errorResponse(404, "not_found", request.method);
    }
    if (url.protocol !== "https:") {
      return errorResponse(400, "https_required", request.method);
    }
    if (!methods.has(request.method)) {
      return errorResponse(405, "method_not_allowed", request.method, {
        allow: [...methods].join(", "),
      });
    }
    const authorization = request.headers.get("authorization") ?? "";
    if (!/^Bearer [A-Za-z0-9._~+/=-]{1,8192}$/.test(authorization)) {
      return errorResponse(401, "authorization_required", request.method);
    }
    try {
      const key = request.headers.get("cf-connecting-ip") ?? "unknown";
      const result = await env.RATE_LIMITER.limit({ key });
      if (!result.success) {
        return errorResponse(429, "rate_limited", request.method, { "retry-after": "60" });
      }
    } catch {
      return errorResponse(503, "rate_limiter_unavailable", request.method);
    }
    // Firefox sends no request body to these endpoints.
    try {
      if (await hasBody(request)) return errorResponse(400, "unexpected_body", request.method);
    } catch {
      return errorResponse(408, "request_body_timeout", request.method);
    }
    try {
      const response = await upstream({ method: request.method, path: url.pathname, authorization });
      const headers = new Headers({
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      });
      for (const name of RESPONSE_HEADERS) {
        const value = response.headers.get(name);
        if (value !== null) headers.set(name, value);
      }
      const noBody = request.method === "HEAD" || [204, 205, 304].includes(response.status);
      return new Response(noBody ? null : response.body, { status: response.status, headers });
    } catch (error) {
      return errorResponse(error?.code === "timeout" ? 504 : 502,
        error?.code === "timeout" ? "upstream_timeout" : "upstream_unavailable", request.method);
    }
  };
}
