// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test } from "@playwright/test";

test.afterEach(async ({ page }) => {
  // Reload can leave asset requests in flight. Finish intercepted requests
  // before Playwright disposes the context and its fetched responses.
  await page.unrouteAll({ behavior: "wait" });
});

for (const reusable of [false, true]) {
test(`administrator creates an assigned ${reusable ? "reusable" : "one-off"} invitation, dismisses its secret, and revokes it`, async ({ page }) => {
  // Exercise browser HTTPS-origin behavior while serving local app fixtures.
  // Server-side permission and redemption tests use the real account manager.
  // Keep invitation state local to this browser: other suites deliberately
  // reset the shared mock to exercise empty accounts.
  const invitations: Record<string, unknown>[] = [];
  const users = [
    { id: "user-it", name: "IT operator", email: "it@example.test", role: "admin", status: "active", is_current: true, is_blocked: false, auto_groups: [] },
    { id: "user-sre", name: "SRE operator", email: "sre@example.test", role: "admin", status: "active", is_current: false, is_blocked: false, auto_groups: ["group-sre"] },
  ];
  await page.route("https://console.example.test/**", async route => {
    const url = new URL(route.request().url());
    // Users must be browser-local too: the empty-account suite can reset
    // the shared directory while this worker chooses an assignee.
    if (url.pathname === "/api/users") { await route.fulfill({ json: users }); return; }
    if (url.pathname === "/api/users/current") { await route.fulfill({ json: users[0] }); return; }
    if (url.pathname === "/api/groups") {
      await route.fulfill({ json: [{ id: "group-sre", name: "sre" }] }); return;
    }
    if (url.pathname === "/api/karst/v1/nodes") {
      await route.fulfill({ json: url.searchParams.has("cursor")
        ? { items: [{ handle: "assigned-node", name: "SRE laptop", platform: "linux", user_id: "user-sre" }], next_cursor: null }
        : { items: [], next_cursor: "second-page" } }); return;
    }
    if (url.pathname === "/api/karst/v1/invitations") {
      if (route.request().method() === "POST") {
        expect(route.request().postDataJSON()).toEqual({ name: "invitation-browser-laptop", groups: ["group-sre"], for_user_id: "user-sre", reusable, usage_limit: reusable ? 2 : 0 });
        const item = { assigned_user_id: "user-sre", reusable, usage_limit: reusable ? 2 : 1, used_times: 0, id: "invitation-browser", name: "invitation-browser-laptop", groups: ["group-sre"], state: "pending", created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 86400000).toISOString() };
        invitations.push(item);
        await route.fulfill({ json: { ...item, credential: "invitation-fixture-secret" } }); return;
      }
      await route.fulfill({ json: invitations }); return;
    }
    if (url.pathname === "/api/karst/v1/invitations/invitation-browser/revoke") {
      invitations[0].state = "revoked";
      await route.fulfill({ json: invitations[0] }); return;
    }
    // Forward local assets while retaining the browser's HTTPS origin. A
    // navigation or reload while the fetch is in flight cancels the request,
    // and Playwright then reports the route as already handled; nothing is
    // waiting for that response, so it is not a failure.
    try {
      const response = await route.fetch({ url: `http://127.0.0.1:4173${url.pathname}${url.search}` });
      await route.fulfill({ response });
    } catch (error) {
      if (!String(error).includes("Route is already handled")) throw error;
    }
  });
  await page.goto("https://console.example.test/#/enroll");
  await page.getByLabel("Assign to user").selectOption("user-sre");
  if (reusable) {
    await page.getByRole("checkbox", { name: "Reusable — many devices" }).check();
    await page.getByLabel("Usage limit (0 means unlimited)").fill("2");
  }
  await page.getByLabel("Device name").fill("invitation-browser-laptop");
  await page.getByRole("checkbox", { name: "sre", exact: true }).check();
  await page.getByRole("button", { name: "Create invitation", exact: true }).focus();
  await page.keyboard.press("Enter");
  const value = await page.getByLabel("Enrollment invitation", { exact: true }).inputValue();
  expect(value).toMatch(/^karst-invite-v1:/);
  const invitationRow = page.locator("li").filter({ hasText: "invitation-browser-laptop" });
  await expect(invitationRow).toContainText("SRE operator");
  await expect(invitationRow).toContainText("pending");
  if (reusable) await expect(invitationRow).toContainText("0 / 2 uses");
  const payload = JSON.parse(Buffer.from(value.slice("karst-invite-v1:".length), "base64url").toString("utf8"));
  expect(payload).toEqual({ server: "https://console.example.test", server_kem_pin: "ab".repeat(1184), server_verify_pin: "cd".repeat(2592), control_minimum_version: 1, setup_key: "invitation-fixture-secret" });
  const storage = await page.evaluate(() => JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage } }));
  expect(storage).not.toContain(payload.setup_key);
  expect(storage).not.toContain(value);
  await page.getByRole("button", { name: "Dismiss invitation" }).click();
  await expect(page.getByLabel("Enrollment invitation", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Auth keys", exact: true })).toHaveCount(0);
  await page.goto("https://console.example.test/#/users");
  await page.getByLabel("Search users").fill("sre@example.test");
  await expect(page.getByRole("cell", { name: "it@example.test", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Details", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("invitation-browser-laptop");
  await expect(page.getByRole("dialog")).toContainText("SRE laptop");
  await page.getByRole("button", { name: "Close", exact: true }).click();
  await page.goto("https://console.example.test/#/enroll");
  await page.getByRole("button", { name: "Revoke invitation-browser-laptop", exact: true }).click();
  await expect(page.locator("li").filter({ hasText: "invitation-browser-laptop" })).toContainText("revoked");
  await page.reload();
  await expect(page.locator("li").filter({ hasText: "invitation-browser-laptop" })).toContainText("revoked");
  await expect(page.getByLabel("Enrollment invitation", { exact: true })).toHaveCount(0);
});

}
