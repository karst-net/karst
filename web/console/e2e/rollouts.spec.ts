// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test } from "@playwright/test";

// Rollouts lives inside Settings, gated to admin/owner (settings.tsx); the
// mock's default user ("user-it") is an admin, so no extra setup is needed.

// Issue #562/ADR-0075's compatibility pre-check, surfaced in the console
// (issue #641): "New rollout plan" offers all four requires_*_schema fields
// for the control component, and createRollout posts whichever ones were
// filled in alongside the required target_digest/verification_ref.
test("New rollout plan posts declared compatibility requirements, omitting blank ones", async ({ page }) => {
  let createdBody: unknown;
  await page.route("**/api/karst/v1/rollouts", async (route) => {
    if (route.request().method() === "GET") { await route.fulfill({ json: [] }); return; }
    createdBody = route.request().postDataJSON();
    await route.fulfill({ status: 201, json: { id: "plan-1", target_release: (createdBody as { target_release: string }).target_release, state: "planned", revision: 1, compatibility: [], components: [] } });
  });

  await page.goto("/#/settings");
  await page.getByRole("button", { name: "New rollout plan" }).click();
  const dialog = page.getByLabel("New rollout plan");
  await dialog.getByLabel("Target release").fill("2026.12");

  await dialog.getByLabel("Target digest").first().fill("sha256:" + "a".repeat(64));
  await dialog.getByLabel("Verification reference").first().fill("cosign verify ok");
  await dialog.getByLabel("Requires Estavelle lifecycle schema (optional)").fill("2");
  await dialog.getByLabel("Requires DNS-zone affinity schema (optional)").fill("1");
  // Aven ingress and exit availability are left blank deliberately.

  // The other two components (estavelle_job, console) don't offer the
  // compatibility fields -- only fill in their required digest/ref.
  await dialog.getByLabel("Target digest").nth(1).fill("sha256:" + "b".repeat(64));
  await dialog.getByLabel("Verification reference").nth(1).fill("cosign verify ok");
  await dialog.getByLabel("Target digest").nth(2).fill("sha256:" + "c".repeat(64));
  await dialog.getByLabel("Verification reference").nth(2).fill("cosign verify ok");

  await dialog.getByRole("button", { name: "Save plan" }).click();

  await expect.poll(() => createdBody).toEqual({
    target_release: "2026.12",
    components: [
      { name: "control", sequence: 0, target_digest: "sha256:" + "a".repeat(64), verification_ref: "cosign verify ok", requires_relay_lifecycle_schema: 2, requires_dns_zone_affinity_schema: 1 },
      { name: "estavelle_job", sequence: 1, target_digest: "sha256:" + "b".repeat(64), verification_ref: "cosign verify ok" },
      { name: "console", sequence: 2, target_digest: "sha256:" + "c".repeat(64), verification_ref: "cosign verify ok" },
    ],
  });
});
