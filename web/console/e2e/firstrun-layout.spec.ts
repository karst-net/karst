// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test } from "@playwright/test";

// #821: the wizard has no sidebar, but it used the sidebar layout, so on a
// wide window its content landed in the 17rem sidebar column -- text
// wrapped every few words and buttons spilled out of each step's box.
test("the first-run wizard uses the full width of a wide window", async ({ page }) => {
  await page.setViewportSize({ width: 1400, height: 900 });
  // Per-request override, as in firstrun-and-settings.spec.ts, so this never
  // flips the shared mock's first-run state for other spec files.
  await page.setExtraHTTPHeaders({ "x-mock-firstrun-completed": "false" });
  await page.goto("/");

  const heading = page.getByRole("heading", { name: "Welcome to Karst" });
  await expect(heading).toBeVisible();

  const main = page.getByRole("main");
  await expect(main).toHaveCount(1);
  const mainBox = await main.boundingBox();
  expect(mainBox).not.toBeNull();
  // The sidebar column is 17rem (272px); the content now gets the window.
  expect(mainBox!.x).toBeLessThan(50);
  expect(mainBox!.width).toBeGreaterThan(1300);

  // The current step's box is wide, and its buttons sit inside it.
  const step = page.locator('.steps li[aria-current="step"]');
  const stepBox = await step.boundingBox();
  expect(stepBox).not.toBeNull();
  expect(stepBox!.width).toBeGreaterThan(1000);
  for (const name of ["Set default domain", "Skip for now"]) {
    const button = await step.getByRole("button", { name }).boundingBox();
    expect(button).not.toBeNull();
    expect(button!.x).toBeGreaterThanOrEqual(stepBox!.x);
    expect(button!.x + button!.width).toBeLessThanOrEqual(stepBox!.x + stepBox!.width);
    expect(button!.y + button!.height).toBeLessThanOrEqual(stepBox!.y + stepBox!.height);
  }
});
