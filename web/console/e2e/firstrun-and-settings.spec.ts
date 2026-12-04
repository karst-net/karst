// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test } from "@playwright/test";

test("a brand-new account sees only the first-run wizard, with no sidebar nav", async ({ page }) => {
  // A per-request header override, not a mutation of the mock's shared
  // firstRunCompleted flag -- that flag gates the entire app for every
  // request, so flipping it globally would race whichever other spec file
  // Playwright happens to run concurrently against this same mock process.
  await page.setExtraHTTPHeaders({ "x-mock-firstrun-completed": "false" });
  await page.goto("/#/domains");

  await expect(page.getByRole("heading", { name: "Welcome to Karst" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Primary" })).toHaveCount(0);

  // Finishing the wizard calls POST /firstrun/complete, which the mock
  // reports truthfully regardless of this header -- but the header would
  // otherwise keep forcing GET /firstrun back to false on every refetch
  // afterwards, including the one `onComplete` triggers. Clearing it here
  // is what lets that refetch see the real (completed) state.
  await page.setExtraHTTPHeaders({});
  await page.getByRole("button", { name: "Skip for now" }).first().click();

  // The default range is inside 100.64.0.0/10, so the step explains the
  // Tailscale conflict and offers a range outside it from what the server
  // allows.
  await expect(page.getByRole("heading", { name: "2. Overlay address range" })).toBeVisible();
  await expect(page.getByText("Tailscale's firewall will drop Karst traffic", { exact: false })).toBeVisible();
  await page.getByRole("button", { name: "10.16.0.0/16" }).click();
  await expect(page.getByLabel("Overlay network (CIDR)")).toHaveValue("10.16.0.0/16");
  await page.getByRole("button", { name: "Use this range" }).click();
  await expect(page.getByText("Overlay network is now 10.16.0.0/16.")).toBeVisible();
  await page.getByRole("button", { name: "Continue" }).click();

  await expect(page.getByRole("heading", { name: "3. Initial groups" })).toBeVisible();
  await page.getByRole("button", { name: "Skip for now" }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "4. Authorized locations" })).toBeVisible();
  await page.getByRole("button", { name: "Finish setup" }).click();

  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Domains" })).toBeVisible();
});

test("guidance text can be toggled off and on from Settings", async ({ page }) => {
  await page.goto("/#/locations");
  await expect(page.getByText("The NOC map draws every one of these as a hollow marker", { exact: false })).toBeVisible();

  await page.goto("/#/settings");
  const toggle = page.getByRole("checkbox", { name: "Show guidance text on each page" });
  await expect(toggle).toBeChecked();
  await toggle.uncheck();

  await page.goto("/#/locations");
  await expect(page.getByText("The NOC map draws every one of these as a hollow marker", { exact: false })).toHaveCount(0);

  await page.goto("/#/settings");
  await page.getByRole("checkbox", { name: "Show guidance text on each page" }).check();
});

test("an infrastructure connection feeds the Authorized Locations region picker", async ({ page }) => {
  await page.goto("/#/connections");
  await page.getByRole("button", { name: "Add infrastructure connection" }).click();
  await expect(page.getByRole("heading", { name: "Add infrastructure connection" })).toBeVisible();
  await page.getByLabel("Connection type").selectOption("aws");
  await page.getByLabel("Access key ID").fill("AKIAEXAMPLE");
  await page.getByLabel("AWS secret access key").fill("shh-it-is-a-secret");
  await page.getByLabel("Connection label").fill("e2e-aws");
  await page.getByRole("button", { name: "Add connection" }).click();
  await expect(page.getByText("e2e-aws was added.")).toBeVisible();
  await expect(page.getByRole("cell", { name: "e2e-aws" })).toBeVisible();

  await page.goto("/#/locations");
  await page.getByRole("button", { name: "Add authorized location" }).click();
  await page.getByRole("combobox", { name: "Infrastructure connection" }).selectOption({ label: "e2e-aws (AWS)" });
  await page.getByRole("combobox", { name: "Region, zone, namespace, datacenter, or cluster member" }).selectOption({ label: "US East (N. Virginia) (us-east-1)" });
  await page.getByRole("button", { name: "Add location" }).click();
  await expect(page.getByText("was added to the authorized locations registry.", { exact: false })).toBeVisible();
  // The dialog deliberately stays open after a successful add (so several
  // zones can be added from the same connection without re-fetching the
  // live list each time) -- close it explicitly before the cleanup below.
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("cell", { name: "US East (N. Virginia) (us-east-1)" })).toBeVisible();

  // Clean up so this fixture-mutating test can be re-run against the shared
  // mock process without accumulating rows across runs.
  page.on("dialog", (dialog) => void dialog.accept());
  await page.getByRole("row", { name: /US East \(N\. Virginia\)/ }).getByRole("button", { name: "Remove" }).click();
  await page.goto("/#/connections");
  await page.getByRole("row", { name: /e2e-aws/ }).getByRole("button", { name: "Remove" }).click();
});

test("a Local Zone not yet opted into on AWS can still be added as an authorized location", async ({ page }) => {
  await page.goto("/#/connections");
  await page.getByRole("button", { name: "Add infrastructure connection" }).click();
  await page.getByLabel("Connection type").selectOption("aws");
  await page.getByLabel("Access key ID").fill("AKIAEXAMPLE");
  await page.getByLabel("AWS secret access key").fill("shh-it-is-a-secret");
  // Read-write only: the mock (matching AWS) hides a not-opted-in zone from a
  // read-only credential entirely -- see discoverAWSLocalZones.
  await page.getByLabel("Connection mode").selectOption("read_write");
  await page.getByLabel("Connection label").fill("e2e-aws-rw");
  await page.getByRole("button", { name: "Add connection" }).click();
  await expect(page.getByText("e2e-aws-rw was added.")).toBeVisible();

  await page.goto("/#/locations");
  await page.getByRole("button", { name: "Add authorized location" }).click();
  await page.getByRole("combobox", { name: "Infrastructure connection" }).selectOption({ label: "e2e-aws-rw (AWS)" });
  await page.getByRole("combobox", { name: "Region, zone, namespace, datacenter, or cluster member" })
    .selectOption({ label: "Los Angeles Local Zone (us-west-2-lax-1) — not enabled yet" });
  await expect(page.getByText("is not opted into use yet", { exact: false })).toBeVisible();
  // The registry declares intent independent of AWS's own opt-in state --
  // enabling is offered alongside, never required, to add the location.
  await expect(page.getByRole("button", { name: "Enable this zone" })).toBeVisible();
  await expect(page.getByText("Coordinates:", { exact: false })).toBeVisible();
  await page.getByRole("button", { name: "Add location" }).click();
  await expect(page.getByText("was added to the authorized locations registry.", { exact: false })).toBeVisible();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("cell", { name: "Los Angeles Local Zone (us-west-2-lax-1)" })).toBeVisible();

  page.on("dialog", (dialog) => void dialog.accept());
  await page.getByRole("row", { name: /Los Angeles Local Zone/ }).getByRole("button", { name: "Remove" }).click();
  await page.goto("/#/connections");
  await page.getByRole("row", { name: /e2e-aws-rw/ }).getByRole("button", { name: "Remove" }).click();
});

test("a Kubernetes connection's namespaces require inline coordinates in the Authorized Locations picker", async ({ page }) => {
  await page.goto("/#/connections");
  await page.getByRole("button", { name: "Add infrastructure connection" }).click();
  await page.getByLabel("Connection type").selectOption("kubernetes");
  await page.getByLabel("Kubeconfig").fill("apiVersion: v1\nkind: Config\ncurrent-context: test\nclusters: []\nusers: []\ncontexts: []\n");
  await page.getByLabel("Connection label").fill("e2e-k8s");
  await page.getByRole("button", { name: "Add connection" }).click();
  await expect(page.getByText("e2e-k8s was added.")).toBeVisible();
  await expect(page.getByRole("cell", { name: "e2e-k8s" })).toBeVisible();

  await page.goto("/#/locations");
  await page.getByRole("button", { name: "Add authorized location" }).click();
  await page.getByRole("combobox", { name: "Infrastructure connection" }).selectOption({ label: "e2e-k8s (KUBERNETES)" });
  const namespaceSelect = page.getByRole("combobox", { name: "Region, zone, namespace, datacenter, or cluster member" });
  await expect(namespaceSelect.locator("option", { hasText: "default" })).toHaveCount(1);
  await namespaceSelect.selectOption({ label: "default" });
  // Kubernetes has no provider-supplied geography and this connection never
  // declared one in Settings -- the dialog should ask for coordinates
  // inline rather than blocking the add.
  await expect(page.getByText("Kubernetes clusters have no provider-supplied geography", { exact: false })).toBeVisible();
  await page.getByLabel("Location latitude").fill("51.5072");
  await page.getByLabel("Location longitude").fill("-0.1276");
  await page.getByRole("button", { name: "Add location" }).click();
  await expect(page.getByText("was added to the authorized locations registry.", { exact: false })).toBeVisible();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("cell", { name: "default" })).toBeVisible();

  page.on("dialog", (dialog) => void dialog.accept());
  await page.getByRole("row", { name: /default/ }).getByRole("button", { name: "Remove" }).click();
  await page.goto("/#/connections");
  await page.getByRole("row", { name: /e2e-k8s/ }).getByRole("button", { name: "Remove" }).click();
});

test("a Nomad connection's datacenters require inline coordinates in the Authorized Locations picker", async ({ page }) => {
  await page.goto("/#/connections");
  await page.getByRole("button", { name: "Add infrastructure connection" }).click();
  await page.getByLabel("Connection type").selectOption("nomad");
  await page.getByLabel("Nomad address").fill("https://nomad.internal:4646");
  await page.getByLabel("Connection label").fill("e2e-nomad");
  await page.getByRole("button", { name: "Add connection" }).click();
  await expect(page.getByText("e2e-nomad was added.")).toBeVisible();
  await expect(page.getByRole("cell", { name: "e2e-nomad" })).toBeVisible();

  await page.goto("/#/locations");
  await page.getByRole("button", { name: "Add authorized location" }).click();
  await page.getByRole("combobox", { name: "Infrastructure connection" }).selectOption({ label: "e2e-nomad (NOMAD)" });
  const datacenterSelect = page.getByRole("combobox", { name: "Region, zone, namespace, datacenter, or cluster member" });
  await expect(datacenterSelect.locator("option", { hasText: "dc1" })).toHaveCount(1);
  await datacenterSelect.selectOption({ label: "dc1" });
  // Nomad has no provider-supplied geography and this connection never
  // declared one in Settings -- the dialog should ask for coordinates
  // inline rather than blocking the add.
  await expect(page.getByText("Nomad clusters have no provider-supplied geography", { exact: false })).toBeVisible();
  await page.getByLabel("Location latitude").fill("40.7128");
  await page.getByLabel("Location longitude").fill("-74.0060");
  await page.getByRole("button", { name: "Add location" }).click();
  await expect(page.getByText("was added to the authorized locations registry.", { exact: false })).toBeVisible();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("cell", { name: "dc1" })).toBeVisible();

  page.on("dialog", (dialog) => void dialog.accept());
  await page.getByRole("row", { name: /dc1/ }).getByRole("button", { name: "Remove" }).click();
  await page.goto("/#/connections");
  await page.getByRole("row", { name: /e2e-nomad/ }).getByRole("button", { name: "Remove" }).click();
});

test("an LXD connection's cluster members require inline coordinates in the Authorized Locations picker", async ({ page }) => {
  await page.goto("/#/connections");
  await page.getByRole("button", { name: "Add infrastructure connection" }).click();
  await page.getByLabel("Connection type").selectOption("lxd");
  await page.getByLabel("LXD address").fill("https://lxd.internal:8443");
  await page.getByLabel("Connection label").fill("e2e-lxd");
  await page.getByRole("button", { name: "Add connection" }).click();
  await expect(page.getByText("e2e-lxd was added.")).toBeVisible();
  await expect(page.getByRole("cell", { name: "e2e-lxd" })).toBeVisible();

  await page.goto("/#/locations");
  await page.getByRole("button", { name: "Add authorized location" }).click();
  await page.getByRole("combobox", { name: "Infrastructure connection" }).selectOption({ label: "e2e-lxd (LXD)" });
  const memberSelect = page.getByRole("combobox", { name: "Region, zone, namespace, datacenter, or cluster member" });
  await expect(memberSelect.locator("option", { hasText: "node1" })).toHaveCount(1);
  await memberSelect.selectOption({ label: "node1" });
  // LXD has no provider-supplied geography and this connection never
  // declared one in Settings -- the dialog should ask for coordinates
  // inline rather than blocking the add.
  await expect(page.getByText("LXD servers have no provider-supplied geography", { exact: false })).toBeVisible();
  await page.getByLabel("Location latitude").fill("47.6062");
  await page.getByLabel("Location longitude").fill("-122.3321");
  await page.getByRole("button", { name: "Add location" }).click();
  await expect(page.getByText("was added to the authorized locations registry.", { exact: false })).toBeVisible();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("cell", { name: "node1" })).toBeVisible();

  page.on("dialog", (dialog) => void dialog.accept());
  await page.getByRole("row", { name: /node1/ }).getByRole("button", { name: "Remove" }).click();
  await page.goto("/#/connections");
  await page.getByRole("row", { name: /e2e-lxd/ }).getByRole("button", { name: "Remove" }).click();
});

test("the overlay range refuses a range the server does not allow", async ({ page }) => {
  await page.goto("/#/settings");
  await expect(page.getByRole("heading", { name: "Overlay address range" })).toBeVisible();
  await page.getByLabel("Overlay network (CIDR)").fill("8.8.0.0/16");
  await page.getByRole("button", { name: "Use this range" }).click();
  await expect(page.getByText("outside the ranges this server allows", { exact: false })).toBeVisible();
});
