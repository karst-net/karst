// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// The production console, loaded under the exact Content Security Policy the
// prod Caddy sends, must work without a single violation -- a policy that
// silently blocks the maplibre worker, the fonts or the GitHub releases read
// would otherwise only show up as a broken page in a real deployment. The
// dev server cannot stand in for this: @vitejs/plugin-react injects an
// inline preamble script there that no strict policy allows, so these tests
// run against `vite preview` of a real build (playwright.config.ts).

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, test, type Page } from "@playwright/test";

const repo = resolve(import.meta.dirname, "../../..");
const read = (path: string) => readFileSync(resolve(repo, path), "utf8");

/** The single quoted value a Caddyfile snippet sets for `field`. */
function snippetHeader(caddyfile: string, snippet: string, field: string): string {
  const body = caddyfile.split(`(${snippet}) {`)[1]?.split("\n}\n")[0];
  const value = body?.match(new RegExp(`\\b${field} "([^"]+)"`))?.[1];
  if (!value) throw new Error(`no ${field} in the (${snippet}) snippet`);
  return value;
}

/** The value of an nginx `add_header <field> "<value>" always;` line. */
function nginxHeader(dockerfile: string, field: string): string {
  const value = dockerfile.match(new RegExp(`add_header ${field} "([^"]+)" always;`))?.[1];
  if (!value) throw new Error(`no add_header ${field} in the console image`);
  return value;
}

const compose = read("deploy/compose/prod/Caddyfile");
const nomad = read("deploy/nomad/prod/Caddyfile");
const image = read("deploy/images/karst-console.Dockerfile");
const consoleCsp = snippetHeader(compose, "console_csp", "Content-Security-Policy");
const edgeFields = ["Strict-Transport-Security", "X-Content-Type-Options", "Referrer-Policy"];

test("every copy of the security headers is the same", () => {
  expect(snippetHeader(nomad, "console_csp", "Content-Security-Policy")).toBe(consoleCsp);
  expect(nginxHeader(image, "Content-Security-Policy")).toBe(consoleCsp);
  for (const field of edgeFields) {
    const value = snippetHeader(compose, "edge_security_headers", field);
    expect(snippetHeader(nomad, "edge_security_headers", field)).toBe(value);
    expect(nginxHeader(image, field)).toBe(value);
  }
  // The portal never reads GitHub, so its policy is the console's without it.
  const portalCsp = snippetHeader(compose, "portal_csp", "Content-Security-Policy");
  expect(snippetHeader(nomad, "portal_csp", "Content-Security-Policy")).toBe(portalCsp);
  expect(portalCsp).toBe(consoleCsp.replace(" https://api.github.com", ""));
});

test("the policy is strict", () => {
  expect(consoleCsp).not.toMatch(/'unsafe-|\*|https?:\/\/(?!api\.github\.com\b)/);
  for (const directive of ["default-src 'self'", "script-src 'self'", "style-src 'self'", "font-src 'self'", "frame-ancestors 'self'", "base-uri 'none'", "object-src 'none'"]) {
    expect(consoleCsp.split("; ")).toContain(directive);
  }
});

test.afterEach(async ({ page }) => {
  // A page can still be loading when its assertions pass. Finish intercepted
  // requests before Playwright disposes the context and its fetched responses.
  await page.unrouteAll({ behavior: "wait" });
});

const preview = `http://127.0.0.1:${process.env.KARST_CONSOLE_PREVIEW_PORT ?? "4174"}`;

/** Serve every preview response with the prod headers, and collect what the
 *  browser blocked or fetched from anywhere other than the console itself. */
async function underProdHeaders(page: Page) {
  const headers: Record<string, string> = { "content-security-policy": consoleCsp };
  for (const field of edgeFields) headers[field.toLowerCase()] = snippetHeader(compose, "edge_security_headers", field);
  await page.route(`${preview}/**`, async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, headers: { ...response.headers(), ...headers } });
  });
  await page.route("https://api.github.com/repos/karst-net/karst/releases**", (route) => route.fulfill({ json: [] }));
  const violations: string[] = [];
  const offOrigin: string[] = [];
  const fonts: string[] = [];
  page.on("console", (message) => { if (message.text().includes("Content Security Policy")) violations.push(message.text()); });
  page.on("pageerror", (error) => { violations.push(`page error: ${error.message}`); });
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.origin !== preview && url.origin !== "https://api.github.com") offOrigin.push(request.url());
  });
  page.on("response", (response) => { if (response.url().endsWith(".woff2") && response.ok()) fonts.push(response.url()); });
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (event) => {
      console.error(`Content Security Policy violation: ${event.violatedDirective} ${event.blockedURI}`);
    });
  });
  return { violations, offOrigin, fonts };
}

for (const route of ["estavelles", "machines", "billing", "settings"]) {
  test(`${route} loads under the prod security headers`, async ({ page }) => {
    const seen = await underProdHeaders(page);
    await page.goto(`${preview}/#/${route}`);
    await expect(page.getByRole("main").getByRole("heading", { level: 2 }).first()).toBeVisible();
    await page.evaluate(() => document.fonts.ready);
    expect(seen.violations).toEqual([]);
    expect(seen.offOrigin).toEqual([]);
    // The self-hosted fonts were actually fetched from the console itself.
    expect(seen.fonts.length).toBeGreaterThan(0);
  });
}

test("the NOC map and its worker load under the prod security headers", async ({ page }) => {
  const seen = await underProdHeaders(page);
  const worker = page.waitForResponse((response) => /maplibre-gl-worker[^/]*\.mjs$/.test(response.url()));
  await page.goto(`${preview}/#/noc`);
  await expect(page.getByRole("application", { name: "Component map" }).locator("canvas")).toBeVisible();
  expect((await worker).ok()).toBe(true);
  // Give the worker time to fetch and parse the basemap before looking.
  await page.waitForTimeout(1500);
  expect(seen.violations).toEqual([]);
  expect(seen.offOrigin).toEqual([]);
});

test("the silent-renew page loads under the prod security headers", async ({ page }) => {
  const seen = await underProdHeaders(page);
  await page.goto(`${preview}/silent-renew.html`);
  await page.waitForLoadState("networkidle");
  expect(seen.violations.filter((text) => !text.startsWith("page error:"))).toEqual([]);
  expect(seen.offOrigin).toEqual([]);
});
