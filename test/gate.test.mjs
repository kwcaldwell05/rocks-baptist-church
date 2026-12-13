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

function createEnv(password, fetchAsset) {
  const calls = [];
  const env = {
    SITE_PASSWORD: password,
    ASSETS: {
      async fetch(input) {
        const url = input instanceof Request ? input.url : String(input);
        calls.push(url);
        if (typeof fetchAsset === "function") return fetchAsset(input);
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
    assert.equal(rawConfig.assets?.not_found_handling, "404-page");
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
    assert.match(source, /\/404\.html/);
    assert.match(source, /status:\s*404/);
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

  it("serves public/404.html with HTTP 404 only after the gate is unlocked", async () => {
    const password = testPassword();
    const notFoundHtml =
      '<!DOCTYPE html><title>Page not found</title><h1>We couldn\'t find that page.</h1><a href="/">Back to the homepage</a>';
    const fetchAsset = (input) => {
      const url = input instanceof Request ? input.url : String(input);
      const pathname = new URL(url).pathname;
      if (pathname === "/404.html") {
        return new Response(notFoundHtml, {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
        });
      }
      if (pathname === "/" || pathname.startsWith("/visit")) {
        return new Response("CHURCH_ASSET Sunday School", {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
        });
      }
      return new Response("generic missing asset", {
        status: 404,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    };

    const locked = createEnv(password, fetchAsset);
    const lockedResponse = await worker.fetch(gateRequest("/no-such-page"), locked.env);
    assert.equal(lockedResponse.status, 200);
    const lockedBody = await lockedResponse.text();
    assert.match(lockedBody, /Site Under Development/);
    assert.doesNotMatch(lockedBody, /We couldn't find that page/);
    assert.equal(locked.calls.length, 0);

    const { env, calls } = createEnv(password, fetchAsset);
    const opened = await unlock(env, "/");
    const cookie = opened.headers.get("Set-Cookie")?.split(";", 1)[0];
    const missing = await worker.fetch(
      gateRequest("/no-such-page", { headers: { Cookie: cookie } }),
      env,
    );
    assert.equal(missing.status, 404);
    assert.equal(missing.statusText, "Not Found");
    assert.equal(missing.headers.get("Cache-Control"), "private, no-store");
    assert.equal(missing.headers.get("Content-Type"), "text/html; charset=utf-8");
    const missingBody = await missing.text();
    assert.equal(missingBody, notFoundHtml);
    assert.match(missingBody, /href="\/"/);
    assert.doesNotMatch(missingBody, /generic missing asset/);
    assert.doesNotMatch(missingBody, /Site Under Development/);
    assert.ok(calls.some((url) => url.endsWith("/404.html")));

    const head = await worker.fetch(
      gateRequest("/no-such-page", { method: "HEAD", headers: { Cookie: cookie } }),
      env,
    );
    assert.equal(head.status, 404);
    assert.equal(await head.text(), "");

    const home = await worker.fetch(gateRequest("/", { headers: { Cookie: cookie } }), env);
    assert.equal(home.status, 200);
    assert.equal(await home.text(), "CHURCH_ASSET Sunday School");
  });
});

describe("public site files", () => {
  const site = readFileSync("public/index.html", "utf8");

  it("hides edit flags and keeps the placeholder copy", () => {
    assert.match(site, /\.edit-flag\{\s*display:\s*none/);
    assert.equal(site.match(/class="edit-flag"/g)?.length, 4);
    assert.match(site, /\[Add a paragraph here from your pastor or a longtime member/);
    assert.match(site, /\[Add a milestone here — a building expansion/);
    assert.match(site, /A short list to start with — tell us what your church actually runs/);
    assert.match(site, /\[Describe your youth program — meeting day, age range, leader\.\]/);
    assert.match(site, /\[Describe any food pantry, visitation, or mission work here\.\]/);
    assert.doesNotMatch(site, /Add church email address/);
    assert.doesNotMatch(site, />Email</);
  });

  it("keeps the founding facts and states both Sunday service times", () => {
    assert.match(site, /Sunday School classes for all ages at 9:30 AM, before Morning Worship at 10:30 AM\./);
    assert.doesNotMatch(site, /alongside the morning service/);
    assert.match(site, /Presenting the good news of Jesus to the Pamplin area since 1772\./);
    assert.match(site, /Working together to make disciples of Jesus Christ for the glory of God\./);
    assert.match(site, /Baptist Faith and Message \(2000\)/);
    assert.match(site, /Southern Baptist Convention/);
    assert.match(site, />1772</);
  });

  it("adds navigation, metadata, and a no-script fallback", () => {
    assert.match(site, /<noscript>[\s\S]*\.reveal\{\s*opacity:\s*1;\s*transform:\s*none;\s*\}/);
    assert.match(site, /<span id="year">2026<\/span>/);
    assert.equal(site.match(/href="#ministries"/g)?.length, 2);
    assert.match(site, /<nav id="siteNav" aria-label="Primary">/);
    assert.match(site, /<nav aria-label="Footer">/);
    assert.match(site, /id="navToggle" type="button"/);
    assert.match(site, /event\.key !== 'Escape'/);
    assert.match(site, /navToggle\.focus\(\)/);
    assert.match(site, /siteNav\.inert/);
    assert.match(site, /visibility:\s*hidden/);
    assert.match(site, /section\{[^}]*scroll-margin-top:\s*84px/);
    assert.doesNotMatch(site, /#beliefs\{[^}]*scroll-margin-top/);
    assert.match(site, /<link rel="canonical" href="https:\/\/rocksbaptist\.org\/">/);
    assert.match(site, /<link rel="icon" type="image\/svg\+xml" href="\/favicon\.svg">/);
    assert.match(site, /property="og:type" content="website"/);
    assert.match(site, /property="og:title"/);
    assert.match(site, /property="og:description"/);
    assert.match(site, /property="og:url" content="https:\/\/rocksbaptist\.org\/"/);
    assert.match(site, /property="og:site_name" content="Rocks Baptist Church"/);
    assert.match(site, /name="twitter:card" content="summary"/);
    assert.match(site, /name="twitter:title"/);
    assert.match(site, /name="twitter:description"/);
  });

  it("ships robots, sitemap, favicon, and a branded 404", () => {
    const robots = readFileSync("public/robots.txt", "utf8");
    assert.match(robots, /^User-agent: \*\nAllow: \/\n\nSitemap: https:\/\/rocksbaptist\.org\/sitemap\.xml\n?$/);
    const sitemap = readFileSync("public/sitemap.xml", "utf8");
    assert.match(sitemap, /<loc>https:\/\/rocksbaptist\.org\/<\/loc>/);
    const favicon = readFileSync("public/favicon.svg", "utf8");
    assert.match(favicon, /<svg\b/);
    assert.match(favicon, /#F2E9D8/);
    assert.match(favicon, /#9A4430/);
    const notFound = readFileSync("public/404.html", "utf8");
    assert.match(notFound, /We couldn't find that page/);
    assert.match(notFound, /href="\/"/);
    assert.match(notFound, /Fraunces/);
    assert.doesNotMatch(notFound, /Site Under Development/);
  });

  it("documents the gate without storing a password", () => {
    const readme = readFileSync("README.md", "utf8");
    assert.match(readme, /rocksbaptist\.org/);
    assert.match(readme, /public\//);
    assert.match(readme, /src\/index\.ts/);
    assert.match(readme, /wrangler\.jsonc/);
    assert.match(readme, /npm test/);
    assert.match(readme, /npx tsc --noEmit/);
    assert.match(readme, /npx wrangler deploy --dry-run/);
    assert.match(readme, /SITE_PASSWORD/);
    assert.match(readme, /not_found_handling/);
    assert.doesNotMatch(readme, /SITE_PASSWORD\s*[:=]\s*["'`]/);
    assert.doesNotMatch(readme, /password\s*[:=]\s*["'`][^"'`]+["'`]/i);
  });
});
