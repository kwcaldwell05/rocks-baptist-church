import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { unstable_dev } from "wrangler";

describe("workerd password gate", () => {
  it(
    "serves public assets only after a password checked in the Workers runtime",
    { timeout: 120_000 },
    async () => {
      const password = `pw-${crypto.randomUUID()}`;
      const dev = await unstable_dev("src/index.ts", {
        config: "wrangler.jsonc",
        local: true,
        logLevel: "error",
        vars: { SITE_PASSWORD: password },
        experimental: {
          disableExperimentalWarning: true,
          disableDevRegistry: true,
          forceLocal: true,
        },
      });

      try {
        const locked = await dev.fetch("/", { redirect: "manual" });
        assert.equal(locked.status, 200);
        assert.equal(locked.headers.get("x-robots-tag"), "noindex, nofollow");
        assert.equal(locked.headers.get("cache-control"), "no-store");
        const lockedBody = await locked.text();
        assert.match(lockedBody, /<meta name="robots" content="noindex, nofollow">/);
        assert.match(lockedBody, /Rocks Baptist Church — Site Under Development/);
        assert.doesNotMatch(lockedBody, /Sunday School/);

        const lockedPdf = await dev.fetch("/baptist-faith-and-message.pdf", { redirect: "manual" });
        assert.equal(lockedPdf.status, 200);
        const lockedPdfBody = await lockedPdf.text();
        assert.match(lockedPdfBody, /Site Under Development/);
        assert.equal(lockedPdfBody.includes("%PDF"), false);

        const lockedMissing = await dev.fetch("/no-such-page", { redirect: "manual" });
        assert.equal(lockedMissing.status, 200);
        const lockedMissingBody = await lockedMissing.text();
        assert.match(lockedMissingBody, /Site Under Development/);
        assert.doesNotMatch(lockedMissingBody, /We couldn't find that page/);

        const lockedRobots = await dev.fetch("/robots.txt", { redirect: "manual" });
        assert.equal(lockedRobots.status, 200);
        assert.match(await lockedRobots.text(), /Site Under Development/);

        const wrong = await dev.fetch("/", {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ password: `${password}-no`, next: "/" }),
          redirect: "manual",
        });
        assert.equal(wrong.status, 401);
        assert.equal(wrong.headers.get("set-cookie"), null);
        assert.match(await wrong.text(), /That password is not correct/);

        const opened = await dev.fetch("/", {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ password, next: "/visit" }),
          redirect: "manual",
        });
        assert.equal(opened.status, 303);
        assert.equal(opened.headers.get("location"), "/visit");
        const setCookie = opened.headers.get("set-cookie") ?? "";
        assert.match(setCookie, /HttpOnly/);
        assert.match(setCookie, /Secure/);
        assert.match(setCookie, /SameSite=Lax/);
        assert.equal(setCookie.includes(password), false);
        const cookie = setCookie.split(";", 1)[0];

        const site = await dev.fetch("/", {
          headers: { cookie },
          redirect: "manual",
        });
        assert.equal(site.status, 200);
        const siteBody = await site.text();
        assert.match(siteBody, /Sunday School/);
        assert.match(siteBody, /id="beliefs"/);
        assert.match(siteBody, /href="\/baptist-faith-and-message\.pdf"/);
        assert.equal(siteBody, readFileSync("public/index.html", "utf8"));

        const missing = await dev.fetch("/no-such-page", {
          headers: { cookie },
          redirect: "manual",
        });
        assert.equal(missing.status, 404);
        assert.equal(missing.headers.get("cache-control"), "private, no-store");
        const missingBody = await missing.text();
        assert.equal(missingBody, readFileSync("public/404.html", "utf8"));
        assert.match(missingBody, /href="\/"/);
        assert.doesNotMatch(missingBody, /Site Under Development/);

        const notFoundFile = await dev.fetch("/404.html", {
          headers: { cookie },
          redirect: "manual",
        });
        assert.equal(notFoundFile.status, 307);
        assert.equal(notFoundFile.headers.get("location"), "/404");
        const prettyNotFound = await dev.fetch("/404", {
          headers: { cookie },
          redirect: "manual",
        });
        assert.equal(prettyNotFound.status, 200);
        assert.equal(await prettyNotFound.text(), readFileSync("public/404.html", "utf8"));

        const robots = await dev.fetch("/robots.txt", {
          headers: { cookie },
          redirect: "manual",
        });
        assert.equal(robots.status, 200);
        assert.equal(await robots.text(), readFileSync("public/robots.txt", "utf8"));

        const sitemap = await dev.fetch("/sitemap.xml", {
          headers: { cookie },
          redirect: "manual",
        });
        assert.equal(sitemap.status, 200);
        assert.equal(await sitemap.text(), readFileSync("public/sitemap.xml", "utf8"));

        const favicon = await dev.fetch("/favicon.svg", {
          headers: { cookie },
          redirect: "manual",
        });
        assert.equal(favicon.status, 200);
        assert.match(favicon.headers.get("content-type") ?? "", /image\/svg\+xml/);
        assert.equal(await favicon.text(), readFileSync("public/favicon.svg", "utf8"));

        const pdf = await dev.fetch("/baptist-faith-and-message.pdf", {
          headers: { cookie },
          redirect: "manual",
        });
        assert.equal(pdf.status, 200);
        assert.match(pdf.headers.get("content-type") ?? "", /^application\/pdf\b/);
        const pdfBytes = Buffer.from(await pdf.arrayBuffer());
        assert.deepEqual(pdfBytes, readFileSync("public/baptist-faith-and-message.pdf"));
        assert.equal(pdfBytes.subarray(0, 5).toString(), "%PDF-");

        const config = await dev.fetch("/wrangler.jsonc", {
          headers: { cookie },
          redirect: "manual",
        });
        const configBody = await config.text();
        assert.equal(config.status === 200 && configBody.includes("run_worker_first"), false);
        assert.doesNotMatch(configBody, /SITE_PASSWORD/);

        const source = await dev.fetch("/src/index.ts", {
          headers: { cookie },
          redirect: "manual",
        });
        const sourceBody = await source.text();
        assert.doesNotMatch(sourceBody, /timingSafeEqual/);
        assert.doesNotMatch(sourceBody, /unlockToken/);

        for (const hidden of ["/.assetsignore", "/package.json", "/wrangler.jsonc", "/src/index.ts"]) {
          const hiddenResponse = await dev.fetch(hidden, {
            headers: { cookie },
            redirect: "manual",
          });
          assert.equal(hiddenResponse.status, 404, hidden);
          const hiddenBody = await hiddenResponse.text();
          assert.match(hiddenBody, /We couldn't find that page/, hidden);
          assert.equal(hiddenBody.includes("run_worker_first"), false, hidden);
          assert.equal(hiddenBody.includes("timingSafeEqual"), false, hidden);
        }
      } finally {
        await dev.stop();
      }
    },
  );
});
