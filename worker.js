/**
 * ==============================================================================
 * Dytth Gateway & Security Engine (Cloudflare Worker)
 * Production Domain: gateway.dytth.xyz
 *
 * All upstream URLs and KV namespace IDs are intentionally externalized to
 * Cloudflare Worker Secrets / environment variables (see wrangler.toml.example).
 * ==============================================================================
 */

// Map Google Drive file IDs -> Cloudflare KV asset keys served at /assets/<key>.
// Replace placeholders with your own Drive file IDs before deploying.
const DRIVE_ASSET_MAP = {
  // "<GOOGLE_DRIVE_FILE_ID>": "<project-slug>-thumbnail.png"
  "EXAMPLE_THUMB_ID": "example-thumbnail.png",
  "EXAMPLE_IMG_1_ID": "example-img-1.png"
};

const VALID_ASSET_KEYS = new Set(Object.values(DRIVE_ASSET_MAP));

const ALLOWED_ORIGINS = new Set([
  "https://dytth.is-a.dev",
  "https://amthanhcu.dytth.xyz",
  "https://dytth.xyz"
]);

const ALLOWED_SITES = new Set([
  "dytth.is-a.dev",
  "amthanhcu.dytth.xyz",
  "dytth.xyz"
]);

const LOCKDOWN_HTML = `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>403 - Forbidden</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; user-select: none; -webkit-user-select: none; }
    body {
      background-color: #030407;
      color: #ff3344;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace, sans-serif;
      height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      overflow: hidden;
    }
    .box { text-align: center; padding: 2.5rem; }
    h1 {
      font-size: clamp(2.8rem, 8.5vw, 6rem);
      font-weight: 900;
      letter-spacing: 0.18em;
      text-transform: uppercase;
      text-shadow: 0 0 35px rgba(255, 51, 68, 0.45), 0 0 70px rgba(255, 51, 68, 0.2);
      margin-bottom: 1.5rem;
      animation: pulse 2.2s infinite ease-in-out;
    }
    p {
      color: #8b949e;
      font-size: clamp(0.85rem, 2vw, 1.15rem);
      font-family: monospace;
      letter-spacing: 0.12em;
    }
    .sub { margin-top: 1rem; font-size: 0.8rem; color: #3b424d; }
    @keyframes pulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.82; transform: scale(0.99); }
    }
  </style>
</head>
<body>
  <div class="box">
    <h1>ĐỪNG TÒ MÒ</h1>
    <p>[ ACCESS RESTRICTED // SYSTEM PROTECTED ]</p>
    <p class="sub">Connection monitored &amp; secured.</p>
  </div>
  <script>
    document.addEventListener('contextmenu', function(e) { e.preventDefault(); return false; });
    document.addEventListener('keydown', function(e) {
      if (
        e.keyCode === 123 ||
        (e.ctrlKey && e.shiftKey && (e.keyCode === 73 || e.keyCode === 74 || e.keyCode === 67)) ||
        (e.ctrlKey && (e.keyCode === 85 || e.keyCode === 83))
      ) {
        e.preventDefault();
        e.stopPropagation();
        return false;
      }
    });
    (function() {
      try {
        var blank = function() {};
        console.log = blank; console.warn = blank; console.error = blank; console.info = blank; console.debug = blank;
        setInterval(function() {
          (function() { return false; }['constructor']('debugger')());
        }, 80);
      } catch(err) {}
    })();
  </script>
</body>
</html>`;

async function readLimitedText(request, maxBytes = 2048) {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

function sanitizeForSheet(val) {
  if (typeof val !== "string") return "";
  const trimmed = val.trim();
  if (/^[=+\-@\t\r]/.test(trimmed)) {
    return "'" + trimmed;
  }
  return trimmed;
}

function getCorsHeaders(request, allowedMethods = "POST, OPTIONS") {
  const origin = request.headers.get("Origin");
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    return {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": allowedMethods,
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Max-Age": "86400",
      "Vary": "Origin"
    };
  }
  return {};
}

function extractDriveId(value) {
  if (typeof value !== "string") return "";
  const m = value.match(/\/file\/d\/([a-zA-Z0-9_-]+)/)
    || value.match(/[?&]id=([a-zA-Z0-9_-]+)/)
    || value.match(/googleusercontent\.com\/d\/([a-zA-Z0-9_-]+)/);
  return m ? m[1] : "";
}

function rewriteDriveUrls(node, origin) {
  if (typeof node === "string") {
    const driveId = extractDriveId(node);
    if (driveId && DRIVE_ASSET_MAP[driveId]) {
      return `${origin}/assets/${DRIVE_ASSET_MAP[driveId]}`;
    }
    return node;
  }
  if (Array.isArray(node)) {
    return node.map(item => rewriteDriveUrls(item, origin));
  }
  if (node && typeof node === "object") {
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      out[k] = rewriteDriveUrls(v, origin);
    }
    return out;
  }
  return node;
}

const rateLimitMap = new Map();
const CLEANUP_INTERVAL = 120000;
let lastCleanup = Date.now();

function checkRateLimit(key, maxRequests = 40, windowMs = 60000) {
  const now = Date.now();
  if (now - lastCleanup > CLEANUP_INTERVAL) {
    for (const [k, v] of rateLimitMap.entries()) {
      if (now > v.resetTime) rateLimitMap.delete(k);
    }
    lastCleanup = now;
  }

  let record = rateLimitMap.get(key);
  if (!record || now > record.resetTime) {
    record = { count: 1, resetTime: now + windowMs };
    rateLimitMap.set(key, record);
    return true;
  }

  record.count += 1;
  return record.count <= maxRequests;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const clientIp = request.headers.get("cf-connecting-ip") || "Unknown";

    if (request.method === "OPTIONS") {
      const corsHeaders = getCorsHeaders(request, "GET, POST, OPTIONS");
      if (!corsHeaders["Access-Control-Allow-Origin"]) {
        return new Response(null, { status: 403 });
      }
      return new Response(null, {
        status: 204,
        headers: corsHeaders
      });
    }

    // Serve static project assets stored in Cloudflare KV + Edge Cache.
    // Checking VALID_ASSET_KEYS in memory prevents bogus requests from burning KV reads.
    if (url.pathname.startsWith("/assets/") && (request.method === "GET" || request.method === "HEAD")) {
      const assetKey = decodeURIComponent(url.pathname.slice("/assets/".length));
      if (!assetKey || assetKey.includes("/") || !/^[a-zA-Z0-9._-]+$/.test(assetKey) || !VALID_ASSET_KEYS.has(assetKey)) {
        return new Response("Not Found", {
          status: 404,
          headers: {
            "Content-Type": "text/plain; charset=UTF-8",
            "Cache-Control": "public, max-age=300",
            "X-Content-Type-Options": "nosniff"
          }
        });
      }

      const cache = caches.default;
      const cacheKey = new Request(url.toString(), { method: "GET" });
      let cached = await cache.match(cacheKey);
      if (cached) {
        if (request.method === "HEAD") {
          return new Response(null, { status: cached.status, headers: cached.headers });
        }
        return cached;
      }

      const { value, metadata } = await env.ASSETS_KV.getWithMetadata(assetKey, { type: "stream", cacheTtl: 86400 });
      if (!value) {
        return new Response("Not Found", {
          status: 404,
          headers: {
            "Content-Type": "text/plain; charset=UTF-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff"
          }
        });
      }

      const headers = new Headers({
        "Content-Type": metadata?.contentType || "application/octet-stream",
        "Cache-Control": "public, max-age=31536000, immutable",
        "Access-Control-Allow-Origin": "*",
        "Cross-Origin-Resource-Policy": "cross-origin",
        "X-Content-Type-Options": "nosniff"
      });
      if (metadata?.size) headers.set("Content-Length", String(metadata.size));

      const response = new Response(value, { status: 200, headers });
      ctx.waitUntil(cache.put(cacheKey, response.clone()));

      if (request.method === "HEAD") {
        return new Response(null, { status: 200, headers });
      }
      return response;
    }

    // Hardened telemetry ingestion relay
    if (url.pathname === "/v1/ping") {
      if (request.method !== "POST") {
        return new Response(JSON.stringify({ error: "Method Not Allowed" }), {
          status: 405,
          headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      const origin = request.headers.get("Origin");
      if (origin && !ALLOWED_ORIGINS.has(origin)) {
        return new Response(JSON.stringify({ error: "Forbidden Origin" }), {
          status: 403,
          headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      const corsHeaders = getCorsHeaders(request, "POST, OPTIONS");

      let rateAllowed = true;
      if (env?.RATE_LIMITER && typeof env.RATE_LIMITER.limit === "function") {
        const rl = await env.RATE_LIMITER.limit({ key: clientIp });
        rateAllowed = rl.success;
      } else {
        rateAllowed = checkRateLimit(`ping_${clientIp}`, 45, 60000);
      }

      if (!rateAllowed) {
        return new Response(JSON.stringify({ error: "Too Many Requests" }), {
          status: 429,
          headers: {
            ...corsHeaders,
            "Content-Type": "application/json",
            "Retry-After": "60",
            "Cache-Control": "no-store, private",
            "X-Content-Type-Options": "nosniff"
          }
        });
      }

      const contentLength = parseInt(request.headers.get("Content-Length") || "0", 10);
      if (contentLength > 2048) {
        return new Response(JSON.stringify({ error: "Payload Too Large" }), {
          status: 413,
          headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      const rawBody = await readLimitedText(request, 2048);
      if (rawBody === null) {
        return new Response(JSON.stringify({ error: "Payload Too Large" }), {
          status: 413,
          headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      let payload;
      try {
        payload = JSON.parse(rawBody);
      } catch {
        return new Response(JSON.stringify({ error: "Invalid JSON" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      if (!payload || typeof payload !== "object") {
        return new Response(JSON.stringify({ error: "Invalid payload" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      const site = String(payload.site || "").trim();
      if (!ALLOWED_SITES.has(site)) {
        return new Response(JSON.stringify({ error: "Invalid site parameter" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      const path = String(payload.path || "/").trim();
      if (path.length > 200 || !/^\/[a-zA-Z0-9_\-./]*$/.test(path)) {
        return new Response(JSON.stringify({ error: "Invalid path parameter" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      const device = String(payload.device || "Desktop").trim();
      if (device !== "Mobile" && device !== "Desktop") {
        return new Response(JSON.stringify({ error: "Invalid device parameter" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      const cid = String(payload.cid || "").trim();
      if (!/^u_[a-zA-Z0-9_-]{6,64}$/.test(cid)) {
        return new Response(JSON.stringify({ error: "Invalid client identifier" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      if (!env.TELEMETRY_BACKEND) {
        return new Response(JSON.stringify({ error: "Telemetry backend not configured" }), {
          status: 503,
          headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      const ref = String(payload.ref || "Direct").slice(0, 150);
      const city = request.cf?.city || "";
      const country = request.cf?.country || "";
      const loc = city ? `${city}, ${country}` : (country || "Unknown");

      const forwardParams = new URLSearchParams({
        site: sanitizeForSheet(site),
        path: sanitizeForSheet(path),
        ref: sanitizeForSheet(ref),
        device: sanitizeForSheet(device),
        cid: sanitizeForSheet(cid),
        ip: sanitizeForSheet(clientIp),
        loc: sanitizeForSheet(loc)
      });

      const forwardUrl = `${env.TELEMETRY_BACKEND}?${forwardParams.toString()}`;
      ctx.waitUntil(fetch(forwardUrl, { method: "GET" }).catch(() => {}));

      return new Response(null, {
        status: 204,
        headers: {
          ...corsHeaders,
          "Cache-Control": "no-store, no-cache, must-revalidate, private"
        }
      });
    }

    // Cached portfolio catalog proxy with Drive-to-KV URL rewriting
    if (url.pathname === "/v1/projects") {
      if (request.method !== "GET") {
        return new Response(JSON.stringify({ error: "Method Not Allowed" }), {
          status: 405,
          headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      const origin = request.headers.get("Origin");
      if (origin && !ALLOWED_ORIGINS.has(origin)) {
        return new Response(JSON.stringify({ error: "Forbidden Origin" }), {
          status: 403,
          headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      const corsHeaders = getCorsHeaders(request, "GET, OPTIONS");

      if (!checkRateLimit(`proj_${clientIp}`, 60, 60000)) {
        return new Response(JSON.stringify({ error: "Too Many Requests" }), {
          status: 429,
          headers: {
            ...corsHeaders,
            "Content-Type": "application/json",
            "Retry-After": "60",
            "Cache-Control": "no-store, private",
            "X-Content-Type-Options": "nosniff"
          }
        });
      }

      if (!env.PROJECTS_BACKEND) {
        return new Response(JSON.stringify({ error: "Projects backend not configured" }), {
          status: 503,
          headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
        });
      }

      try {
        const upstream = await fetch(env.PROJECTS_BACKEND, {
          headers: { "Accept": "application/json" },
          cf: { cacheTtl: 300, cacheEverything: true }
        });

        if (!upstream.ok) {
          return new Response(JSON.stringify({ error: "Upstream database temporarily unavailable" }), {
            status: 502,
            headers: { ...corsHeaders, "Content-Type": "application/json", "X-Content-Type-Options": "nosniff" }
          });
        }

        const rawJson = await upstream.json();
        const rewritten = rewriteDriveUrls(rawJson, url.origin);
        return new Response(JSON.stringify(rewritten), {
          status: 200,
          headers: {
            ...corsHeaders,
            "Content-Type": "application/json; charset=UTF-8",
            "Cache-Control": "public, max-age=60, s-maxage=300",
            "X-Content-Type-Options": "nosniff"
          }
        });
      } catch (err) {
        console.error(JSON.stringify({ message: "projects gateway failed", error: err instanceof Error ? err.message : String(err) }));
        return new Response(JSON.stringify({ error: "Gateway internal error" }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json", "X-Content-Type-Options": "nosniff" }
        });
      }
    }

    return new Response(LOCKDOWN_HTML, {
      status: 403,
      headers: {
        "Content-Type": "text/html; charset=UTF-8",
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "X-Content-Type-Options": "nosniff"
      }
    });
  }
};
