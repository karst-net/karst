// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const aven = "node-0002-karst-fixture-handle";
const managed = { id: "estavelle-exit-denver", name: "denver internet egress", source_groups: ["group-sre"], aven, networks: ["0.0.0.0/0"], ports: "*" };
const subnet = { id: "vpc", name: "Production VPC", source_groups: ["group-engineering"], networks: ["10.10.0.0/16"], ports: "443" };
const devices = { id: "devices", name: "Servers", source_groups: ["group-sre"], target_groups: ["group-engineering"], ports: "22" };

type Saved = { grants: Array<Record<string, unknown>> };

/** Serves a policy with these grants, and returns the documents saved. */
async function open(page: Page, ...grants: Array<Record<string, unknown>>) {
  const saved: Saved[] = [];
  await page.route("**/api/karst/v1/policy", async (route) => {
    if (route.request().method() === "PUT") saved.push(JSON.parse(route.request().postDataJSON().document));
    await route.fulfill({ json: { version: 7, document: JSON.stringify({ grants }), author: "user-it", created_at: "2026-12-01T00:00:00Z" } });
  });
  await page.goto("/#/groups/access");
  await expect(page.getByRole("heading", { name: "Access grants" })).toBeVisible();
  return saved;
}

const apply = async (page: Page) => {
  await page.getByRole("button", { name: "Review access changes" }).click();
  await page.getByRole("checkbox", { name: "I reviewed the access changes." }).check();
  await page.getByRole("button", { name: "Apply access changes" }).click();
  await expect(page.getByRole("status")).toContainText("Access changes saved");
};
const row = (page: Page, name: string) => page.locator("tbody tr").filter({ hasText: name });
const record = (page: Page) => page.getByRole("checkbox", { name: "Record which destinations these groups reach" });

test("a managed exit names its Aven and allows only its recording to change", async ({ page }) => {
  const saved = await open(page, managed, devices);
  const exit = row(page, managed.name);
  await expect(exit).toContainText("Internet (IPv4), only through prod-db-01");
  await expect(exit.getByRole("link", { name: "Configure in Estavelles" })).toBeVisible();
  await expect(exit.getByRole("button")).toHaveCount(1);
  await expect(row(page, devices.name)).toContainText("Not available");

  await exit.getByRole("button", { name: `Change recording for ${managed.name}` }).click();
  await expect(record(page)).not.toBeChecked();
  await expect(page.getByRole("dialog")).toContainText("host names of the sites and services used");
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  await record(page).check();
  await page.getByRole("button", { name: "Review access changes" }).click();
  await expect(page.getByRole("list", { name: "Recording changes" })).toContainText(`Record the destinations sre reach under ${managed.name}: Internet (IPv4), only through prod-db-01`);
  await page.getByRole("checkbox", { name: "I reviewed the access changes." }).check();
  await page.getByRole("button", { name: "Apply access changes" }).click();
  await expect(page.getByRole("status")).toContainText("Access changes saved");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(saved).toEqual([{ grants: [{ ...managed, audit: true }, devices] }]);
});

test("recording can be stopped, and the review says so", async ({ page }) => {
  const saved = await open(page, { ...subnet, audit: true });
  await expect(row(page, subnet.name)).toContainText("Requested");
  await page.getByRole("button", { name: `Edit ${subnet.name}` }).click();
  await expect(record(page)).toBeChecked();
  await expect(page.getByRole("dialog")).not.toContainText("host names");
  await record(page).uncheck();
  await page.getByRole("button", { name: "Review access changes" }).click();
  await expect(page.getByRole("list", { name: "Recording changes" })).toContainText(`Stop recording destinations under ${subnet.name}`);
  await page.getByRole("button", { name: "Back" }).click();
  await apply(page);
  expect(saved[0].grants[0].audit).toBe(false);
});

// The server refuses both settings on a grant without networks.
test("changing the destination type drops the Aven and the recording", async ({ page }) => {
  const saved = await open(page, { ...subnet, aven, audit: true });
  await page.getByRole("button", { name: `Edit ${subnet.name}` }).click();
  await expect(page.getByText("This grant applies only through prod-db-01.")).toBeVisible();
  await page.getByLabel("Destination type").selectOption("groups");
  await expect(record(page)).toHaveCount(0);
  await page.getByRole("group", { name: "Destination groups" }).getByRole("checkbox", { name: "engineering" }).check();
  await apply(page);
  expect(saved[0].grants[0]).not.toHaveProperty("aven");
  expect(saved[0].grants[0]).not.toHaveProperty("audit");
});

test("a managed route is configured through its Estavelle", async ({ page }) => {
  await page.route("**/api/routes", (route) => route.fulfill({ json: [{ id: "estavelle-exit-denver-0", network_id: "denver", description: "", enabled: true, network: "0.0.0.0/0", peer_groups: [], groups: ["group-sre"], metric: 9999, masquerade: true, keep_route: false }] }));
  await page.goto("/#/avens");
  await expect(row(page, "denver").getByRole("link", { name: "Configure in Estavelles" })).toBeVisible();
  await expect(row(page, "denver").getByRole("button", { name: "Delete" })).toHaveCount(0);
});

// A control server from before the fix sends null where nothing changed.
test("a change can be reviewed when the server lists nothing as added or removed", async ({ page }) => {
  await page.route("**/api/karst/v1/policy/preview", (route) => route.fulfill({ json: { added: null, removed: null, ssh_added: null, ssh_removed: null } }));
  const saved = await open(page, managed);
  await page.getByRole("button", { name: `Change recording for ${managed.name}` }).click();
  await record(page).check();
  await page.getByRole("button", { name: "Review access changes" }).click();
  await expect(page.getByRole("dialog", { name: "Review access changes" })).toContainText("0 connections added; 0 removed");
  await page.getByRole("button", { name: "Back" }).click();
  await apply(page);
  expect(saved[0].grants[0].audit).toBe(true);
});

test("an Aven is not called unavailable before the device names load", async ({ page }) => {
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/karst/v1/nodes**", async (route) => { await held; await route.continue(); });
  await open(page, managed);
  await expect(row(page, managed.name)).toContainText("only through one Aven");
  release();
  await expect(row(page, managed.name)).toContainText("only through prod-db-01");
});

test("the review names the networks and the Aven that a change gives access to", async ({ page }) => {
  const flow = { source: "node-0001-karst-fixture-handle", protocol: "tcp", ports: "0-65535" };
  await page.route("**/api/karst/v1/policy/preview", (route) => route.fulfill({ json: { added: [{ ...flow, destination: "0.0.0.0/0", aven }], removed: [{ ...flow, destination: "10.10.0.0/16", ports: "443" }], ssh_added: [], ssh_removed: [] } }));
  await open(page, subnet);
  await page.getByRole("button", { name: `Remove ${subnet.name}` }).click();
  const review = page.getByRole("dialog", { name: "Review access changes" });
  await expect(review).toContainText("1 connections added; 1 removed");
  await expect(review.getByRole("listitem").nth(0)).toHaveText(/^Allow .+ to Internet \(IPv4\), all ports, only through prod-db-01$/);
  await expect(review.getByRole("listitem").nth(1)).toHaveText(/^Remove .+ to 10\.10\.0\.0\/16, port 443$/);
});
