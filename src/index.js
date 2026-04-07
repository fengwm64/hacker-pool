const DEFAULT_USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

const HEADER_PRESETS = {
  wechat: {
    Referer: "https://mp.weixin.qq.com/",
  },
};

const FORWARDED_HEADER_BLOCKLIST = new Set([
  "cf-connecting-ip",
  "cf-ipcountry",
  "cf-ray",
  "cf-visitor",
  "connection",
  "content-length",
  "host",
  "transfer-encoding",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
]);

const RESPONSE_HEADER_BLOCKLIST = new Set([
  "connection",
  "content-length",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "set-cookie",
  "set-cookie2",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

const SUPPORTED_PROXY_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]);

function json(data, init = {}) {
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json; charset=utf-8");
  }
  return new Response(JSON.stringify(data, null, 2), {
    ...init,
    headers,
  });
}

function getAllowedOrigins(env) {
  const raw = env.ALLOWED_ORIGINS?.trim();
  if (!raw) return null;
  if (raw === "*") return "*";

  const origins = raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);

  return origins.length ? new Set(origins) : null;
}

function buildCorsHeaders(request, env) {
  const requestOrigin = request.headers.get("Origin");
  const allowedOrigins = getAllowedOrigins(env);
  let allowOrigin = "*";

  if (allowedOrigins === "*") {
    allowOrigin = requestOrigin || "*";
  } else if (allowedOrigins instanceof Set) {
    if (requestOrigin && allowedOrigins.has(requestOrigin)) {
      allowOrigin = requestOrigin;
    } else {
      allowOrigin = requestOrigin ? "null" : "*";
    }
  } else if (requestOrigin) {
    allowOrigin = requestOrigin;
  }

  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers":
      request.headers.get("Access-Control-Request-Headers") || "Authorization, Content-Type",
    "Access-Control-Expose-Headers": "Content-Type, Location, X-Proxy-URL, X-Upstream-Status",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

function applyCorsHeaders(headers, request, env) {
  const corsHeaders = buildCorsHeaders(request, env);

  Object.entries(corsHeaders).forEach(([key, value]) => {
    if (key.toLowerCase() === "vary" && headers.has("Vary")) {
      const merged = new Set(
        `${headers.get("Vary")},${value}`
          .split(",")
          .map((item) => item.trim())
          .filter(Boolean),
      );
      headers.set("Vary", [...merged].join(", "));
      return;
    }

    headers.set(key, value);
  });
}

function errorResponse(request, env, message, status = 400, extra = {}) {
  return json(
    {
      ok: false,
      error: message,
      ...extra,
    },
    {
      status,
      headers: buildCorsHeaders(request, env),
    },
  );
}

function parseBoolean(value, fallback = false) {
  if (typeof value === "boolean") return value;
  if (typeof value !== "string") return fallback;

  const normalized = value.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) return true;
  if (["0", "false", "no", "off"].includes(normalized)) return false;
  return fallback;
}

function getTimeoutMs(env) {
  const raw = Number(env.REQUEST_TIMEOUT_MS || 15000);
  if (!Number.isFinite(raw)) return 15000;
  return Math.max(1000, Math.min(raw, 30000));
}

function getMaxBodyBytes(env) {
  const raw = Number(env.MAX_BODY_BYTES || 1024 * 1024);
  if (!Number.isFinite(raw)) return 1024 * 1024;
  return Math.max(1024, Math.min(raw, 10 * 1024 * 1024));
}

function getAllowedHosts(env) {
  const raw = env.ALLOWED_HOSTS?.trim();
  if (!raw) return null;

  const hosts = raw
    .split(",")
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);

  return hosts.length ? new Set(hosts) : null;
}

function ensureAuthorized(request, env) {
  if (!env.TOKEN) return;

  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7)
    : new URL(request.url).searchParams.get("token");

  if (token !== env.TOKEN) {
    throw new HttpError("Unauthorized", 401);
  }
}

function ensureOriginAllowed(request, env) {
  const requestOrigin = request.headers.get("Origin");
  const allowedOrigins = getAllowedOrigins(env);

  if (!requestOrigin || !allowedOrigins || allowedOrigins === "*") {
    return;
  }

  if (!allowedOrigins.has(requestOrigin)) {
    throw new HttpError("Origin not allowed", 403);
  }
}

function assertPlainObject(value, name) {
  if (Object.prototype.toString.call(value) !== "[object Object]") {
    throw new HttpError(`${name} must be a plain object`);
  }
}

function isPrivateHostname(hostname) {
  const host = hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host === "::1") return true;

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    const parts = host.split(".").map((item) => Number(item));
    if (parts.some((item) => item < 0 || item > 255)) return true;

    if (parts[0] === 10) return true;
    if (parts[0] === 127) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 0) return true;
  }

  if (host.startsWith("fc") || host.startsWith("fd")) return true;
  return false;
}

function validateTargetURL(rawURL, env) {
  let target;
  try {
    target = new URL(rawURL);
  } catch {
    throw new HttpError("URL not valid");
  }

  if (!["http:", "https:"].includes(target.protocol)) {
    throw new HttpError("Only http/https URLs are supported");
  }

  if (target.username || target.password) {
    throw new HttpError("Target URL cannot include credentials");
  }

  if (parseBoolean(env.BLOCK_PRIVATE_HOSTS ?? "true", true) && isPrivateHostname(target.hostname)) {
    throw new HttpError("Private or local targets are not allowed");
  }

  const allowedHosts = getAllowedHosts(env);
  if (allowedHosts && !allowedHosts.has(target.hostname.toLowerCase())) {
    throw new HttpError("Target host is not in ALLOWED_HOSTS", 403);
  }

  return target;
}

function normalizeBody(rawBody, headers, maxBodyBytes) {
  if (rawBody === undefined || rawBody === null || rawBody === "") {
    return undefined;
  }

  let body = rawBody;
  if (typeof rawBody === "object" && !(rawBody instanceof ArrayBuffer) && !(rawBody instanceof Uint8Array)) {
    body = JSON.stringify(rawBody);
    if (!headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json; charset=utf-8");
    }
  } else if (typeof rawBody !== "string") {
    body = String(rawBody);
  }

  const size = new TextEncoder().encode(body).byteLength;
  if (size > maxBodyBytes) {
    throw new HttpError(`Body too large, max ${maxBodyBytes} bytes`, 413);
  }

  return body;
}

function normalizeTargetHeaders(rawHeaders, presetName) {
  const headers = new Headers();
  const presetHeaders = HEADER_PRESETS[presetName] || {};

  Object.entries(presetHeaders).forEach(([key, value]) => {
    headers.set(key, String(value));
  });

  Object.entries(rawHeaders || {}).forEach(([key, value]) => {
    if (value === undefined || value === null) return;

    const lower = key.toLowerCase();
    if (FORWARDED_HEADER_BLOCKLIST.has(lower)) return;
    if (lower.startsWith("cf-")) return;

    headers.set(key, String(value));
  });

  if (!headers.has("User-Agent")) {
    headers.set("User-Agent", DEFAULT_USER_AGENT);
  }

  return headers;
}

async function parseRequest(request, env) {
  const method = request.method.toUpperCase();
  let payload = {};

  if (method === "GET") {
    const url = new URL(request.url);
    const headersRaw = url.searchParams.get("headers");

    payload = {
      url: url.searchParams.get("url") || "",
      method: url.searchParams.get("method") || "GET",
      body: url.searchParams.get("body") ?? undefined,
      preset: url.searchParams.get("platform") || url.searchParams.get("preset") || "",
      followRedirects: url.searchParams.get("followRedirects") ?? env.FOLLOW_REDIRECTS,
      headers: headersRaw ? safeParseJSON(headersRaw, "headers not valid") : {},
    };
  } else if (method === "POST") {
    const contentType = request.headers.get("Content-Type") || "";
    if (!contentType.toLowerCase().includes("application/json")) {
      throw new HttpError("POST requests must use application/json");
    }

    payload = await safeReadJSON(request);
  } else {
    throw new HttpError("Only GET, POST and OPTIONS are supported", 405);
  }

  assertPlainObject(payload, "request body");

  const targetURL = validateTargetURL(payload.url, env);
  const targetMethod = String(payload.method || "GET").toUpperCase();
  if (!SUPPORTED_PROXY_METHODS.has(targetMethod)) {
    throw new HttpError(`Unsupported target method: ${targetMethod}`);
  }

  const rawHeaders = payload.headers || {};
  assertPlainObject(rawHeaders, "headers");

  const headers = normalizeTargetHeaders(rawHeaders, payload.preset);
  const body = normalizeBody(payload.body, headers, getMaxBodyBytes(env));
  if ((targetMethod === "GET" || targetMethod === "HEAD") && body !== undefined) {
    throw new HttpError(`${targetMethod} method cannot include a body`);
  }

  return {
    targetURL,
    targetMethod,
    targetHeaders: headers,
    targetBody: body,
    followRedirects: parseBoolean(payload.followRedirects ?? env.FOLLOW_REDIRECTS, true),
  };
}

function safeParseJSON(text, errorMessage) {
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(errorMessage);
  }
}

async function safeReadJSON(request) {
  try {
    return await request.json();
  } catch {
    throw new HttpError("Request body must be valid JSON");
  }
}

function copyResponseHeaders(sourceHeaders, targetHeaders) {
  sourceHeaders.forEach((value, key) => {
    if (RESPONSE_HEADER_BLOCKLIST.has(key.toLowerCase())) return;
    targetHeaders.set(key, value);
  });
}

async function fetchWithTimeout(input, init, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort("Request timeout"), timeoutMs);

  try {
    return await fetch(input, {
      ...init,
      signal: controller.signal,
    });
  } catch (error) {
    if (error?.name === "AbortError") {
      throw new HttpError(`Upstream request timed out after ${timeoutMs}ms`, 504);
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

class HttpError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = "HttpError";
    this.status = status;
  }
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: buildCorsHeaders(request, env),
      });
    }

    try {
      ensureOriginAllowed(request, env);
      ensureAuthorized(request, env);
      const { targetURL, targetMethod, targetHeaders, targetBody, followRedirects } =
        await parseRequest(request, env);

      const upstream = await fetchWithTimeout(
        targetURL.toString(),
        {
          method: targetMethod,
          headers: targetHeaders,
          body: targetBody,
          redirect: followRedirects ? "follow" : "manual",
        },
        getTimeoutMs(env),
      );

      const headers = new Headers();
      copyResponseHeaders(upstream.headers, headers);
      applyCorsHeaders(headers, request, env);
      headers.set("X-Proxy-URL", targetURL.toString());
      headers.set("X-Upstream-Status", String(upstream.status));

      return new Response(upstream.body, {
        status: upstream.status,
        headers,
      });
    } catch (error) {
      if (error instanceof HttpError) {
        return errorResponse(request, env, error.message, error.status);
      }

      return errorResponse(request, env, "Internal Server Error", 500, {
        detail: String(error?.message || error),
      });
    }
  },
};
