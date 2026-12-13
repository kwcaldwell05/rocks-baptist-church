# Rocks Baptist Church

The website for Rocks Baptist Church in Pamplin, Virginia, published at [rocksbaptist.org](https://rocksbaptist.org/).

## Repository layout

- `public/` — static files served as the site, including `index.html`, `404.html`, `favicon.svg`, `robots.txt`, and `sitemap.xml`
- `src/index.ts` — Cloudflare Worker that holds the development password gate
- `wrangler.jsonc` — Worker and static-asset configuration

## Local testing

```bash
npm test
npx tsc --noEmit
npx wrangler deploy --dry-run
```

## Development password gate

While the site is being finished, `src/index.ts` runs before any static file is served (`assets.run_worker_first`). The Worker reads the `SITE_PASSWORD` secret, set with `npx wrangler secret put SITE_PASSWORD`. That value is not stored in the repository.

If the secret is missing or empty, every request fails closed with HTTP 503 and the site is not served. Otherwise visitors get a password form. A matching submission sets an HttpOnly cookie and redirects back to the requested path. Until that cookie is present, static files are not served, and responses include `X-Robots-Tag: noindex, nofollow`.

Unknown paths return `public/404.html` with HTTP 404 only after the gate accepts the visitor. An unauthenticated request for a missing path still receives the password form.

### Remove the gate at launch

1. In `wrangler.jsonc`, delete `main`.
2. Delete `assets.binding` and `assets.run_worker_first`. Keep `assets.directory` and `assets.not_found_handling` so unknown paths still return `public/404.html`.
3. Delete `src/index.ts`.
4. Deploy with `npx wrangler deploy`.
5. Delete the secret with `npx wrangler secret delete SITE_PASSWORD`.
