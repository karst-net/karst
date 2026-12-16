// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test, type Page } from "@playwright/test";

// #687: a provisioned aven's version is changed make-before-break from the
// Provisioned tab; a failed change is retried, never restarted.

const releases = [
  { tag_name: "v1.4.0", draft: false, published_at: "2026-12-10T00:00:00Z" },
  { tag_name: "v1.3.0", draft: false, published_at: "2026-12-01T00:00:00Z" },
];
const base = { infra_connection_id: "conn-1", location: "us-west-2", exit_v4: true, permitted_groups: [], state: "ready", image: "ghcr.io/karst-net/karstd:v1.3.0" };

async function openProvisioned(page: Page, allocations: object[]) {
  await page.route("https://api.github.com/repos/karst-net/karst/releases**", (route) => route.fulfill({ json: releases }));
  await page.route("**/api/karst/v1/aven-allocations", (route) => route.fulfill({ json: allocations }));
  await page.goto("/#/avens");
  await page.getByRole("button", { name: "Provisioned" }).click();
}

test("Change version starts a replacement at the chosen release after review", async ({ page }) => {
  const ready = { ...base, id: "aven-1", name: "oregon", revision: 4 };
  let body: unknown;
  await page.route(`**/api/karst/v1/aven-allocations/${ready.id}/replace`, async (route) => {
    body = route.request().postDataJSON();
    await route.fulfill({ json: { ...ready, revision: 5, desired_image: "ghcr.io/karst-net/karstd:v1.4.0", replacement_state: "provisioning" } });
  });
  await openProvisioned(page, [ready]);

  await page.getByRole("row", { name: /oregon/ }).getByRole("button", { name: "Change version" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByLabel("New version")).toHaveValue("v1.4.0");
  await expect(dialog.getByRole("option", { name: "v1.3.0 (running)" })).toHaveAttribute("disabled", "");
  const start = dialog.getByRole("button", { name: "Start version change" });
  await expect(start).toBeDisabled();
  await dialog.getByLabel("I reviewed this change.").check();
  await start.click();

  await expect.poll(() => body).toEqual({ revision: 4, desired_image: "v1.4.0" });
  await expect(page.getByText("oregon version change started.", { exact: false })).toBeVisible();
});

test("a replacement in flight shows its progress and offers no second change", async ({ page }) => {
  const confirming = { ...base, id: "aven-2", name: "denver", revision: 7, desired_image: "ghcr.io/karst-net/karstd:v1.4.0", replacement_state: "confirming", replacement_traffic_quiet: false, replacement_devices_reached: 3, replacement_devices_online: 4 };
  await openProvisioned(page, [confirming]);

  const row = page.getByRole("row", { name: /denver/ });
  await expect(row).toContainText("Changing version to v1.4.0");
  await expect(row).toContainText("3 of 4 online devices updated");
  await expect(row.getByRole("button", { name: "Change version" })).toHaveCount(0);
  await expect(row.getByRole("button", { name: "Retry replacement" })).toHaveCount(0);
});

test("a failed replacement says the current node still serves and is retried", async ({ page }) => {
  const failed = { ...base, id: "aven-3", name: "tokyo", revision: 9, desired_image: "ghcr.io/karst-net/karstd:v1.4.0", replacement_state: "failed", replacement_failed_step: "admitting", replacement_failure_reason: "the new aven did not report forwarding" };
  let retried: unknown;
  await page.route(`**/api/karst/v1/aven-allocations/${failed.id}/retry-replacement`, async (route) => {
    retried = route.request().postDataJSON();
    await route.fulfill({ json: { ...failed, revision: 10, replacement_state: "admitting", replacement_failed_step: undefined } });
  });
  await openProvisioned(page, [failed]);

  const row = page.getByRole("row", { name: /tokyo/ });
  await expect(row).toContainText("Version change failed at admitting");
  await expect(row).toContainText("keeps serving");
  await expect(row.getByRole("button", { name: "Change version" })).toHaveCount(0);
  await row.getByRole("button", { name: "Retry replacement" }).click();
  await expect.poll(() => retried).toEqual({ revision: 9 });
});

// #688: the dialog says what happens to the exit's egress IP before the
// change is confirmed.
test("Change version says whether the exit keeps its egress IP", async ({ page }) => {
  const kept = { ...base, id: "aven-4", name: "oregon", revision: 2, egress_address: "203.0.113.7" };
  const changes = { ...base, id: "aven-5", name: "denver", revision: 3 };
  await openProvisioned(page, [kept, changes]);

  await expect(page.getByRole("row", { name: /oregon/ })).toContainText("Egress 203.0.113.7");
  await page.getByRole("row", { name: /oregon/ }).getByRole("button", { name: "Change version" }).click();
  let dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("The exit keeps its egress IP, 203.0.113.7");
  await dialog.getByRole("button", { name: "Cancel" }).click();

  await page.getByRole("row", { name: /denver/ }).getByRole("button", { name: "Change version" }).click();
  dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("This exit's egress IP will change");
});
