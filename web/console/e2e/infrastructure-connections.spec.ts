// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test } from "@playwright/test";
import { AxeBuilder } from "@axe-core/playwright";

// Issue #561/ADR-0077: the per-connection approved-image registry that
// bounds an estavelle allocation's/replacement's `image` the same way
// launch defaults and placements already bound every other dimension of
// launch shape (ADR-0045 §6).
const connection = { id: "conn-aws", type: "aws", mode: "read_write", label: "Primary AWS", created_at: "2026-01-01T00:00:00Z", supports_allocation: true, placements: [] };
const karstReleases = [{ tag_name: "v1.4.0", draft: false, published_at: "2026-12-01T00:00:00Z" }];

async function mockConnectionsPage(page: import("@playwright/test").Page) {
  await page.route("**/api/karst/v1/infrastructure-connections", (route) => route.fulfill({ json: [connection] }));
  await page.route("https://api.github.com/repos/karst-net/karst/releases**", (route) => route.fulfill({ json: karstReleases }));
}

test("approving an image lists it as active, and retiring it marks it Retired without removing it", async ({ page }) => {
  let images: Record<string, unknown>[] = [];
  await mockConnectionsPage(page);
  await page.route(`**/api/karst/v1/infrastructure-connections/${connection.id}/approved-images`, async (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON();
      const image = { id: "img-1", ...body, created_at: "2026-12-09T00:00:00Z", retired_at: null };
      images = [...images, image];
      await route.fulfill({ status: 201, json: image });
      return;
    }
    await route.fulfill({ json: images });
  });
  let retired: string | undefined;
  await page.route(`**/api/karst/v1/infrastructure-connections/${connection.id}/approved-images/img-1`, async (route) => {
    retired = "img-1";
    images = images.map((image) => image.id === "img-1" ? { ...image, retired_at: "2026-12-09T01:00:00Z" } : image);
    await route.fulfill({ status: 204 });
  });

  await page.goto("/#/connections");
  await page.getByRole("row", { name: /Primary AWS/ }).getByRole("button", { name: "Approved images" }).click();
  await expect(page.getByRole("heading", { name: "Approved images" })).toBeVisible();
  await expect(page.getByText("No images approved yet.")).toBeVisible();

  // The GitHub-release convenience prefills Image/Label; the admin still
  // reviews before submitting -- it never auto-submits.
  await page.getByLabel("Import from GitHub release").selectOption("v1.4.0");
  await expect(page.getByLabel("Approved image", { exact: true })).toHaveValue("ghcr.io/karst-net/karst-estavelle:v1.4.0");
  await expect(page.getByLabel("Approved image label")).toHaveValue("v1.4.0");

  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);

  await page.getByRole("button", { name: "Approve image" }).click();
  await expect(page.getByText("v1.4.0 was approved for Primary AWS.")).toBeVisible();
  const row = page.getByRole("row", { name: /ghcr\.io\/karst-net\/karst-estavelle:v1\.4\.0/ });
  await expect(row).toContainText("Active");

  page.on("dialog", (dialog) => dialog.accept());
  await row.getByRole("button", { name: "Retire" }).click();
  await expect.poll(() => retired).toBe("img-1");
  await expect(page.getByText("v1.4.0 was retired.")).toBeVisible();
  await expect(row).toContainText("Retired");
  // Retiring never removes the row -- it is kept, same as a setup key's
  // Revoked flag, so what a still-running allocation was approved against
  // is never lost.
  await expect(row).toBeVisible();
  await expect(row.getByRole("button", { name: "Retire" })).toHaveCount(0);
});

test("only a connection that supports allocation offers Approved images", async ({ page }) => {
  const readOnly = { ...connection, id: "conn-ro", label: "Read-only AWS", mode: "read_only" };
  const kubernetes = { id: "conn-k8s", type: "kubernetes", mode: "read_write", label: "Primary k8s", created_at: "2026-01-01T00:00:00Z", supports_allocation: false };
  await page.route("**/api/karst/v1/infrastructure-connections", (route) => route.fulfill({ json: [connection, readOnly, kubernetes] }));
  await page.route(`**/api/karst/v1/infrastructure-connections/${connection.id}/approved-images`, (route) => route.fulfill({ json: [] }));

  await page.goto("/#/connections");
  await expect(page.getByRole("row", { name: /Primary AWS/ }).getByRole("button", { name: "Approved images" })).toBeVisible();
  await expect(page.getByRole("row", { name: /Read-only AWS/ }).getByRole("button", { name: "Approved images" })).toHaveCount(0);
  await expect(page.getByRole("row", { name: /Primary k8s/ }).getByRole("button", { name: "Approved images" })).toHaveCount(0);
});
