/**
 * Development password gate for the Rocks Baptist Church site.
 *
 * SITE_PASSWORD is a Worker secret (`npx wrangler secret put SITE_PASSWORD`).
 * This file must never contain the password. If the secret is missing or
 * empty, every request fails closed and static assets are not served.
 *
 * Remove the gate by deleting this script and the Worker entry in
 * wrangler.jsonc, deploying, then deleting the SITE_PASSWORD secret.
 *
 * Unknown paths are served from public/404.html with HTTP 404 only after
 * this gate allows the request. Unauthenticated requests never receive it.
 */

type GateEnv = Env & {
  /** Worker secret. Set with `wrangler secret put SITE_PASSWORD`. Never commit a value. */
  SITE_PASSWORD?: string;
};

const COOKIE_NAME = "rbc_dev_gate";
const TOKEN_CONTEXT = "rocks-baptist-church-dev-gate-v1";
const COOKIE_MAX_AGE_SECONDS = 60 * 60 * 24 * 30;
const MAX_FORM_BYTES = 8 * 1024;
const NOT_FOUND_ASSET = "/404.html";
const PAGE_TITLE = "Rocks Baptist Church — Site Under Development";

export default {
  async fetch(request: Request, env: GateEnv): Promise<Response> {
    try {
      return await handleRequest(request, env);
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "development gate failed",
          error: error instanceof Error ? error.message : "unknown",
        }),
      );
      return htmlResponse(
        request,
        unavailablePage(),
        500,
      );
    }
  },
} satisfies ExportedHandler<GateEnv>;

async function handleRequest(request: Request, env: GateEnv): Promise<Response> {
  const password = configuredPassword(env);
  if (password === null) {
    console.error(
      JSON.stringify({
        message: "SITE_PASSWORD is missing or empty; refusing to serve the site",
      }),
    );
    return htmlResponse(request, unavailablePage(), 503);
  }

  const presented = readCookie(request, COOKIE_NAME);
  if (presented !== null && (await sameSecret(presented, await unlockToken(password)))) {
    return serveAsset(request, env);
  }

  if (request.method === "POST") {
    return submitPassword(request, password);
  }

  if (request.method === "GET" || request.method === "HEAD") {
    return htmlResponse(request, gatePage(requestNext(request), false), 200);
  }

  return methodNotAllowed(request);
}

function configuredPassword(env: GateEnv): string | null {
  const value = env.SITE_PASSWORD;
  if (typeof value !== "string" || value.length === 0) return null;
  return value;
}

async function submitPassword(request: Request, password: string): Promise<Response> {
  const submission = await readSubmission(request);
  if (submission === null) {
    return htmlResponse(request, gatePage(requestNext(request), false), 400);
  }

  const next = submission.next === null ? requestNext(request) : safeNextPath(submission.next);
  if (!(await sameSecret(submission.password, password))) {
    console.log(
      JSON.stringify({
        message: "development gate rejected password",
        path: new URL(request.url).pathname,
      }),
    );
    return htmlResponse(request, gatePage(next, true), 401);
  }

  const headers = gateHeaders();
  headers.set("Location", next);
  headers.set("Set-Cookie", sessionCookie(await unlockToken(password)));
  return new Response(null, { status: 303, headers });
}

async function serveAsset(request: Request, env: GateEnv): Promise<Response> {
  const asset = await env.ASSETS.fetch(request);
  if (asset.status === 404 && new URL(request.url).pathname !== NOT_FOUND_ASSET) {
    await asset.body?.cancel();
    return notFoundPage(request, env);
  }
  return privateAsset(asset);
}

async function notFoundPage(request: Request, env: GateEnv): Promise<Response> {
  const pageUrl = new URL(NOT_FOUND_ASSET, request.url);
  const page = await env.ASSETS.fetch(new Request(pageUrl, { method: "GET" }));
  const headers = new Headers(page.headers);
  applyPrivateCache(headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "text/html; charset=utf-8");
  }
  if (request.method === "HEAD") await page.body?.cancel();
  return new Response(request.method === "HEAD" ? null : page.body, {
    status: 404,
    statusText: "Not Found",
    headers,
  });
}

function privateAsset(asset: Response): Response {
  const headers = new Headers(asset.headers);
  applyPrivateCache(headers);
  return new Response(asset.body, {
    status: asset.status,
    statusText: asset.statusText,
    headers,
  });
}

function applyPrivateCache(headers: Headers): void {
  // Keep the unlocked site out of shared caches. run_worker_first invokes this
  // Worker on every request; a public cache entry would skip that check.
  headers.set("Cache-Control", "private, no-store");
  headers.set("CDN-Cache-Control", "no-store");
}

async function unlockToken(password: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(TOKEN_CONTEXT),
  );
  return toHex(new Uint8Array(signature));
}

async function sameSecret(left: string, right: string): Promise<boolean> {
  const encoder = new TextEncoder();
  const [leftHash, rightHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(left)),
    crypto.subtle.digest("SHA-256", encoder.encode(right)),
  ]);
  return crypto.subtle.timingSafeEqual(leftHash, rightHash);
}

function sessionCookie(token: string): string {
  return `${COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${COOKIE_MAX_AGE_SECONDS}`;
}

function readCookie(request: Request, name: string): string | null {
  const header = request.headers.get("Cookie");
  if (header === null) return null;
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator === -1) continue;
    if (part.slice(0, separator).trim() !== name) continue;
    const raw = part.slice(separator + 1).trim();
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }
  return null;
}

async function readSubmission(
  request: Request,
): Promise<{ password: string; next: string | null } | null> {
  const type = request.headers.get("content-type") ?? "";
  if (!type.toLowerCase().startsWith("application/x-www-form-urlencoded")) return null;

  const text = await readLimitedText(request, MAX_FORM_BYTES);
  if (text === null) return null;

  const params = new URLSearchParams(text);
  return {
    password: params.get("password") ?? "",
    next: params.get("next"),
  };
}

async function readLimitedText(request: Request, maxBytes: number): Promise<string | null> {
  const declared = request.headers.get("content-length");
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > maxBytes)) {
    return null;
  }

  const body = request.body;
  if (body === null) return "";

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value === undefined) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } catch (error) {
    console.error(
      JSON.stringify({
        message: "failed to read password form",
        error: error instanceof Error ? error.message : "unknown",
      }),
    );
    return null;
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

function requestNext(request: Request): string {
  const url = new URL(request.url);
  return safeNextPath(`${url.pathname}${url.search}`);
}

function safeNextPath(candidate: string | null): string {
  if (candidate === null || candidate.length === 0 || candidate.length > 2048) return "/";
  if (!candidate.startsWith("/") || candidate.startsWith("//") || candidate.includes("\\")) {
    return "/";
  }
  if (/[\u0000-\u001F\u007F]/.test(candidate)) return "/";

  let url: URL;
  try {
    url = new URL(candidate, "https://gate.invalid");
  } catch {
    return "/";
  }
  if (url.origin !== "https://gate.invalid" || url.username !== "" || url.password !== "") {
    return "/";
  }
  const next = `${url.pathname}${url.search}`;
  if (!next.startsWith("/") || next.startsWith("//") || next.includes("\\")) return "/";
  if (/[\u0000-\u001F\u007F]/.test(next)) return "/";
  return next;
}

function methodNotAllowed(request: Request): Response {
  const headers = gateHeaders();
  headers.set("Allow", "GET, HEAD, POST");
  return new Response(request.method === "HEAD" ? null : "Method not allowed", {
    status: 405,
    headers,
  });
}

function gateHeaders(): Headers {
  const headers = new Headers();
  headers.set("Cache-Control", "no-store");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  );
  return headers;
}

function htmlResponse(request: Request, body: string, status: number): Response {
  const headers = gateHeaders();
  headers.set("Content-Type", "text/html; charset=utf-8");
  return new Response(request.method === "HEAD" ? null : body, { status, headers });
}

function unavailablePage(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${PAGE_TITLE}</title>
</head>
<body>
<p>This site is temporarily unavailable.</p>
</body>
</html>`;
}

function gatePage(next: string, invalid: boolean): string {
  const error = invalid
    ? `<p class="error" id="gate-error" role="alert">That password is not correct.</p>`
    : "";
  const describedBy = invalid ? ` aria-describedby="gate-error" aria-invalid="true"` : "";
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${PAGE_TITLE}</title>
<style>
  :root {
    color-scheme: light;
    --parchment: #f2e9d8;
    --walnut: #362419;
    --charcoal: #211712;
    --brick: #9a4430;
    --line: rgba(54, 36, 25, 0.18);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100dvh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: max(24px, env(safe-area-inset-top)) 20px max(24px, env(safe-area-inset-bottom));
    background: var(--parchment);
    color: var(--walnut);
    font-family: Georgia, "Iowan Old Style", "Palatino Linotype", Palatino, serif;
  }
  main {
    width: min(100%, 26rem);
  }
  h1 {
    margin: 0 0 12px;
    font-size: clamp(1.7rem, 5vw, 2.15rem);
    font-weight: 500;
    line-height: 1.15;
    color: var(--charcoal);
  }
  p {
    margin: 0 0 22px;
    font-family: "Source Sans 3", "Segoe UI", sans-serif;
    font-size: 1.05rem;
    line-height: 1.5;
  }
  form { display: flex; flex-direction: column; gap: 12px; }
  label {
    font-family: "Segoe UI", sans-serif;
    font-size: 0.82rem;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }
  input {
    width: 100%;
    min-height: 48px;
    padding: 12px 14px;
    border: 1.5px solid var(--line);
    border-radius: 4px;
    background: #fffdf8;
    color: var(--charcoal);
    font: inherit;
    font-size: 16px;
  }
  button {
    min-height: 48px;
    border: 0;
    border-radius: 4px;
    background: var(--brick);
    color: #f2e9d8;
    font-family: "Segoe UI", sans-serif;
    font-size: 1rem;
    font-weight: 600;
    cursor: pointer;
  }
  .error {
    margin: 0;
    color: #7a2e1e;
    font-family: "Segoe UI", sans-serif;
    font-size: 0.98rem;
  }
  :focus-visible { outline: 3px solid var(--brick); outline-offset: 3px; }
</style>
</head>
<body>
<main>
  <h1>${PAGE_TITLE}</h1>
  <p>This site is not public yet. Enter the development password to continue.</p>
  <form method="post" action="${escapeHtml(next)}">
    <input type="hidden" name="next" value="${escapeHtml(next)}">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck="false" required${describedBy}>
    ${error}
    <button type="submit">Continue</button>
  </form>
</main>
</body>
</html>`;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function toHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}
