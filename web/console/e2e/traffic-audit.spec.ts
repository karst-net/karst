// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { readFile } from "node:fs/promises";
import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const records = (page: Page) => page.getByRole("table").nth(1).locator("tbody tr");
const search = (page: Page) => page.getByRole("button", { name: "Search" }).click();

test.beforeEach(async ({ page }) => {
  await page.goto("/#/traffic-audit");
  await expect(page.getByRole("heading", { name: "Traffic audit", level: 2 })).toBeVisible();
});

// Every read is written to the audit log, so opening the page must not be one.
test("nothing is read until a search is asked for", async ({ page }) => {
  const reads: string[] = [];
  page.on("request", (request) => { if (request.url().includes("/traffic-audit?")) reads.push(request.url()); });
  await expect(page.getByLabel("Device").locator("option")).toHaveCount(51);
  expect(reads).toEqual([]);
  await search(page);
  await expect(page.getByRole("status")).toContainText("Showing the latest 200 records");
  expect(reads).toHaveLength(1);
});

test("missing reports are shown before the records", async ({ page }) => {
  await search(page);
  await expect(page.getByText("Some records are missing")).toBeVisible();
  await expect(page.getByText("2 of 3 reporters did not cover the whole period")).toBeVisible();
  const reporters = page.getByRole("table").first().locator("tbody tr");
  await expect(reporters).toHaveCount(3);
  await expect(reporters.nth(0)).toContainText("too many destinations to keep");
  await expect(reporters.nth(0)).toContainText("nothing received since its last report");
  await expect(reporters.nth(1).locator("td").last()).toHaveText("None");
  await expect(reporters.nth(2)).toContainText("Nothing received");
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
});

test("later pages keep the period of the first", async ({ page }) => {
  await search(page);
  await expect(records(page)).toHaveCount(200);
  const next = page.waitForRequest((request) => request.url().includes("cursor="));
  const first = await page.evaluate(() => performance.getEntriesByType("resource").map((entry) => entry.name).find((name) => name.includes("/traffic-audit?")));
  await page.getByRole("button", { name: "Load more" }).click();
  for (const key of ["start", "end"]) expect(new URL((await next).url()).searchParams.get(key)).toBe(new URL(first!).searchParams.get(key));
  await expect(records(page)).toHaveCount(235);
  await expect(page.getByRole("button", { name: "Load more" })).toHaveCount(0);
});

test("Internet destinations show host names and what they do not show", async ({ page }) => {
  const caveat = page.getByText("This is not a complete list of the sites someone visited");
  await page.getByLabel("Record type").selectOption("aven_subnet_flow");
  await expect(page.getByLabel("Host name")).toBeDisabled();
  await page.getByLabel("Destination address").fill("10.20.0.5");
  await search(page);
  await expect(records(page)).toHaveCount(1);
  // A device that is no longer enrolled has no name to show.
  await expect(records(page)).toContainText("node-removed-karst-fixture-handle");
  await expect(records(page)).toContainText("10.20.0.5 ICMP");
  await expect(caveat).toHaveCount(0);

  await page.getByLabel("Record type").selectOption("aven_exit_flow");
  await page.getByLabel("Destination address").fill("");
  await search(page);
  await expect(records(page)).toHaveCount(2);
  await expect(caveat).toBeVisible();
  await page.getByLabel("Host name").fill("www.example.com");
  await search(page);
  await expect(records(page)).toHaveCount(1);
  await expect(records(page)).toContainText("203.0.113.7:443 TCP");
  // Exact, though the number is beyond what JavaScript can count to.
  await expect(records(page).locator("td").nth(5)).toHaveAttribute("title", "9007199254740993 bytes");
});

test("subnet destinations to your own resolvers show the names looked up", async ({ page }) => {
  const caveat = page.getByText("A DNS query name is what a device asked one of your own resolvers for");
  await page.getByLabel("Record type").selectOption("aven_exit_flow");
  await expect(page.getByLabel("DNS query name")).toBeDisabled();
  await page.getByLabel("Record type").selectOption("aven_subnet_flow");
  await search(page);
  await expect(records(page)).toHaveCount(2);
  await expect(caveat).toBeVisible();
  await page.getByLabel("DNS query name").fill("payroll.corp.example.test");
  await search(page);
  await expect(records(page)).toHaveCount(1);
  await expect(records(page)).toContainText("payroll.corp.example.test");
  await expect(records(page)).toContainText("10.10.0.53:53 UDP");
});

test("an export has the filters and period of the search on screen", async ({ page }) => {
  await page.getByLabel("Record type").selectOption("aven_exit_flow");
  await search(page);
  await expect(records(page)).toHaveCount(2);
  // Changed, but not searched for.
  await page.getByLabel("Record type").selectOption("aven_usage");
  for (const format of ["JSON", "CSV"]) {
    const download = page.waitForEvent("download");
    await page.getByRole("button", { name: `Export ${format}` }).click();
    const file = await download;
    expect(file.suggestedFilename()).toMatch(new RegExp(`^karst-traffic-audit-.*\\.${format.toLowerCase()}$`));
    const content = await readFile(await file.path(), "utf8");
    expect(content).toContain("www.example.com");
    expect(content).not.toContain("aven_usage");
    if (format === "JSON") expect(JSON.parse(content).reporters).toHaveLength(3);
    await expect(page.getByRole("status")).toContainText(`as ${format}`);
  }
});

test("an empty result is not presented as no traffic", async ({ page }) => {
  await page.getByLabel("Destination address").fill("192.0.2.1");
  await search(page);
  await expect(page.getByRole("heading", { name: "No matching records" })).toBeVisible();
  await expect(page.getByText("Check completeness above before reading this as no traffic")).toBeVisible();
});

test("a refused search replaces the previous result", async ({ page }) => {
  await search(page);
  await expect(records(page)).toHaveCount(200);
  await page.route("**/traffic-audit?**", (route) => route.fulfill({ status: 403, json: { message: "traffic audit permission denied" } }));
  await search(page);
  await expect(page.getByRole("alert")).toContainText("Only this account's owners and administrators");
  await expect(page.getByRole("table")).toHaveCount(0);
  await page.getByLabel("Period").selectOption("custom");
  await page.getByLabel("From", { exact: true }).fill("2026-12-02T10:00");
  await page.getByLabel("To", { exact: true }).fill("2026-12-01T10:00");
  await search(page);
  await expect(page.getByRole("alert")).toContainText("The end must be after the start");
});
