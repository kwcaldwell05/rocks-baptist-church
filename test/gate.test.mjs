import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { experimental_readRawConfig } from "wrangler";
import worker from "../src/index.ts";

if (typeof crypto.subtle.timingSafeEqual !== "function") {
  Object.defineProperty(crypto.subtle, "timingSafeEqual", {
    configurable: true,
    writable: true,
    value(left, right) {
      const a = new Uint8Array(left);
      const b = new Uint8Array(right);
      if (a.byteLength !== b.byteLength) {
        throw new Error("Input buffers must have the same byte length");
      }
      let mismatch = 0;
      for (let i = 0; i < a.byteLength; i++) mismatch |= a[i] ^ b[i];
      return mismatch === 0;
    },
  });
}

function testPassword() {
  return `pw-${crypto.randomUUID()}`;
}

function createEnv(password) {
  const calls = [];
  const env = {
    SITE_PASSWORD: password,
    ASSETS: {
      async fetch(input) {
        const url = input instanceof Request ? input.url : String(input);
        calls.push(url);
        return new Response("CHURCH_ASSET Sunday School", {
          status: 200,
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "public, max-age=14400",
          },
        });
      },
    },
  };
  return { env, calls };
}

function gateRequest(path, init) {
  return new Request(`https://rocks.example${path}`, init);
}

async function unlock(env, next = "/") {
  const response = await worker.fetch(
    gateRequest(next, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        password: env.SITE_PASSWORD,
        next,
      }),
    }),
    env,
  );
  return response;
}

describe("wrangler config", () => {
  it("runs the Worker before static assets and keeps source out of the asset directory", () => {
    const { rawConfig } = experimental_readRawConfig({ config: "wrangler.jsonc" });
    assert.equal(rawConfig.main, "src/index.ts");
    assert.equal(rawConfig.assets?.directory, "./public");
    assert.equal(rawConfig.assets?.binding, "ASSETS");
    assert.equal(rawConfig.assets?.run_worker_first, true);
    assert.equal(rawConfig.workers_dev, false);
    assert.equal(JSON.stringify(rawConfig).includes("SITE_PASSWORD"), false);

    const site = readFileSync("public/index.html", "utf8");
    assert.match(site, /Sunday School/);
    assert.throws(() => readFileSync("index.html", "utf8"));

    const ignore = readFileSync("public/.assetsignore", "utf8");
    assert.match(ignore, /wrangler\.jsonc/);
    assert.match(ignore, /src\//);

    const source = readFileSync("src/index.ts", "utf8");
    assert.match(source, /timingSafeEqual/);
    assert.match(source, /HMAC/);
    assert.match(source, /env\.ASSETS\.fetch\(request\)/);
    assert.doesNotMatch(source, /SITE_PASSWORD\s*[:=]\s*["'`]/);
    assert.doesNotMatch(source, /SITE_PASSWORD\s*\?\?/);
    assert.doesNotMatch(source, /SITE_PASSWORD\s*\|\|/);
  });
});

describe("development password gate", () => {
  it("fails closed when SITE_PASSWORD is missing or empty", async () => {
    for (const password of [undefined, ""]) {
      const { env, calls } = createEnv(password);
      const response = await worker.fetch(gateRequest("/"), env);
      assert.equal(response.status, 503);
      assert.equal(response.headers.get("Cache-Control"), "no-store");
      assert.equal(response.headers.get("X-Robots-Tag"), "noindex, nofollow");
      const body = await response.text();
      assert.match(body, /noindex, nofollow/);
      assert.doesNotMatch(body, /type="password"/);
      assert.doesNotMatch(body, /Sunday School/);
      assert.equal(calls.length, 0);
    }
  });

  it("shows a noindex password form and does not serve the site", async () => {
    const password = testPassword();
    const { env, calls } = createEnv(password);
    const response = await worker.fetch(gateRequest("/visit?when=sunday"), env);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    assert.equal(response.headers.get("X-Robots-Tag"), "noindex, nofollow");
    const body = await response.text();
    assert.match(body, /<title>Rocks Baptist Church — Site Under Development<\/title>/);
    assert.match(body, /<meta name="robots" content="noindex, nofollow">/);
    assert.match(body, /type="password"/);
    assert.match(body, /name="next" value="\/visit\?when=sunday"/);
    assert.doesNotMatch(body, /Sunday School/);
    assert.doesNotMatch(body, new RegExp(password));
    assert.equal(calls.length, 0);
  });

  it("does not serve worker source paths before authentication", async () => {
    const { env, calls } = createEnv(testPassword());
    const response = await worker.fetch(gateRequest("/src/index.ts"), env);
    assert.equal(response.status, 200);
    const body = await response.text();
    assert.match(body, /Site Under Development/);
    assert.doesNotMatch(body, /timingSafeEqual/);
    assert.equal(calls.length, 0);
  });

  it("rejects a wrong password without setting a cookie", async () => {
    const password = testPassword();
    const { env, calls } = createEnv(password);
    const response = await worker.fetch(
      gateRequest("/", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ password: `${password}-no`, next: "/" }),
      }),
      env,
    );
    assert.equal(response.status, 401);
    assert.equal(response.headers.get("Set-Cookie"), null);
    assert.equal(response.headers.get("X-Robots-Tag"), "noindex, nofollow");
    const body = await response.text();
    assert.match(body, /That password is not correct/);
    assert.doesNotMatch(body, new RegExp(password));
    assert.equal(calls.length, 0);
  });

  it("sets an HttpOnly Secure SameSite cookie and redirects to a safe path", async () => {
    const password = testPassword();
    const { env, calls } = createEnv(password);
    const response = await unlock(env, "/visit?when=sunday");
    assert.equal(response.status, 303);
    assert.equal(response.headers.get("Location"), "/visit?when=sunday");
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    const cookie = response.headers.get("Set-Cookie");
    assert.ok(cookie);
    assert.match(cookie, /^rbc_dev_gate=[0-9a-f]{64}; HttpOnly; Secure; SameSite=Lax; Path=\/; Max-Age=\d+$/);
    assert.equal(cookie.includes(password), false);
    assert.equal(calls.length, 0);

    const token = cookie.slice("rbc_dev_gate=".length, cookie.indexOf(";"));
    const { env: unlocked, calls: assetCalls } = createEnv(password);
    const page = await worker.fetch(
      gateRequest("/visit?when=sunday", { headers: { Cookie: `theme=light; rbc_dev_gate=${token}` } }),
      unlocked,
    );
    assert.equal(page.status, 200);
    assert.equal(await page.text(), "CHURCH_ASSET Sunday School");
    assert.equal(page.headers.get("Cache-Control"), "private, no-store");
    assert.equal(assetCalls.length, 1);
  });

  it("rejects open redirects and header injection in the return path", async () => {
    const password = testPassword();
    const attacks = [
      "https://evil.example/phish",
      "//evil.example",
      "///evil.example",
      "/\\evil.example",
      "/\\/\\evil.example",
      "/\r\nLocation: https://evil.example",
      "/\nSet-Cookie: a=b",
    ];
    for (const next of attacks) {
      const { env } = createEnv(password);
      const response = await worker.fetch(
        gateRequest("/", {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ password, next }),
        }),
        env,
      );
      assert.equal(response.status, 303, next);
      const location = response.headers.get("Location") ?? "";
      assert.equal(/[\r\n\0]/.test(location), false, next);
      assert.equal(new URL(location, "https://rocks.example").origin, "https://rocks.example", location);
      assert.equal(location, "/", next);
    }
  });

  it("does not accept a cookie minted for a different password", async () => {
    const first = createEnv(testPassword());
    const issued = await unlock(first.env, "/");
    const token = issued.headers.get("Set-Cookie")?.split(";", 1)[0];
    const second = createEnv(testPassword());
    const response = await worker.fetch(
      gateRequest("/", { headers: { Cookie: token } }),
      second.env,
    );
    assert.equal(response.status, 200);
    assert.match(await response.text(), /type="password"/);
    assert.equal(second.calls.length, 0);
  });

  it("escapes the return path written into the form", async () => {
    const { env, calls } = createEnv(testPassword());
    const scripted = await worker.fetch(gateRequest('/"><script>alert(1)</script>'), env);
    const scriptedBody = await scripted.text();
    assert.equal(scriptedBody.includes("<script>alert"), false);
    assert.match(scriptedBody, /%3Cscript%3E/);

    const query = await worker.fetch(gateRequest("/visit?a=1&b=2"), env);
    assert.match(await query.text(), /value="\/visit\?a=1&amp;b=2"/);
    assert.equal(calls.length, 0);
  });

  it("answers HEAD with gate headers and an empty body", async () => {
    const { env, calls } = createEnv(testPassword());
    const response = await worker.fetch(gateRequest("/", { method: "HEAD" }), env);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    assert.equal(await response.text(), "");
    assert.equal(calls.length, 0);
  });

  it("rejects unexpected methods and oversized forms", async () => {
    const password = testPassword();
    const { env, calls } = createEnv(password);
    const put = await worker.fetch(gateRequest("/", { method: "PUT" }), env);
    assert.equal(put.status, 405);
    assert.match(put.headers.get("Allow") ?? "", /POST/);

    const chunk = new Uint8Array(5000);
    const oversized = await worker.fetch(
      gateRequest("/", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(chunk);
            controller.enqueue(chunk);
            controller.close();
          },
        }),
        duplex: "half",
      }),
      env,
    );
    assert.equal(oversized.status, 400);
    assert.equal(calls.length, 0);
  });
});
