// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test } from "@playwright/test";
import { AxeBuilder } from "@axe-core/playwright";

const avenInventory = { schema_version: 1, avens: [], unresolved_routes: [], unsupported_routes: [] };
// ADR-0072: an AWS connection offers only locations it has a placement in.
const placement = { location: "us-west-2", region: "us-west-2", cluster_arn: "arn:aws:ecs:us-west-2:111111111111:cluster/karst", execution_role_arn: "arn:aws:iam::111111111111:role/karst-estavelle-execution-x", cpu: "256", memory: "512", log_group: "/karst/estavelle", subnet_id: "subnet-1", security_group_ids: ["sg-1"], compute_type: "fargate", aven_capable: false, created_at: "2026-01-01T00:00:00Z" };
const connection = { id: "conn-aws", type: "aws", mode: "read_write", label: "Primary AWS", created_at: "2026-01-01T00:00:00Z", supports_allocation: true, placements: [placement] };
const resources = [{ code: "us-west-2", name: "US West (Oregon)", kind: "region", lat: 45.84, lon: -119.7 }];
const group = { id: "group-engineering", name: "engineering", peers_count: 32, resources_count: 0 };
// requireAuthorizedLocation (server) and AllocateEstavelle's own picker (console)
// both require the target already be in Authorized Locations -- matches
// resources[0]'s coordinates exactly, the same way a real admin would have
// added it from the discovered region before allocating against it.
const authorizedLocations = [{ id: "location-us-west-2", lat: 45.84, lon: -119.7, label: "US West (Oregon)" }];
// Issue #561/ADR-0077: both AllocateEstavelle's "Version" field and
// "Change version" (estavelle-services.tsx) list the chosen connection's
// own approved-image registry instead of a live GitHub call -- newest
// first, matching ListApprovedImages' own order, so the default version
// selection ("v1.3.0", the most recently approved) is deterministic.
const approvedImages = [
  { id: "img-1", image: "v1.3.0", label: "v1.3.0", created_at: "2026-11-01T00:00:00Z" },
  { id: "img-2", image: "v1.2.0", label: "v1.2.0", created_at: "2026-10-01T00:00:00Z" },
];

async function mockEstavelleServicesPage(page: import("@playwright/test").Page) {
  await page.route("**/api/karst/v1/estavelles", (route) => route.fulfill({ json: [] }));
  await page.route("**/api/karst/v1/avens", (route) => route.fulfill({ json: avenInventory }));
  await page.route("**/api/groups", (route) => route.fulfill({ json: [group] }));
  await page.route("**/api/karst/v1/estavelle-services**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/publication")) { await route.fulfill({ json: { mode: "legacy" } }); return; }
    if (path.endsWith("/admission-targets")) { await route.fulfill({ json: [] }); return; }
    await route.fulfill({ json: [] });
  });
  await page.route("**/api/karst/v1/infrastructure-connections", (route) => route.fulfill({ json: [connection] }));
  await page.route(`**/api/karst/v1/infrastructure-connections/${connection.id}/resources`, (route) => route.fulfill({ json: resources }));
  await page.route(`**/api/karst/v1/infrastructure-connections/${connection.id}/approved-images`, (route) => route.fulfill({ json: approvedImages }));
  await page.route("**/api/karst/v1/locations", (route) => route.fulfill({ json: authorizedLocations }));
}

test("allocating a relay walks discovery, reviews, and posts the expected request", async ({ page }) => {
  const created: unknown[] = [];
  const stored: unknown[] = [];
  await mockEstavelleServicesPage(page);
  await page.route("**/api/karst/v1/estavelle-allocations", async (route) => {
    if (route.request().method() === "GET") { await route.fulfill({ json: stored }); return; }
    const body = route.request().postDataJSON();
    created.push(body);
    const allocation = { id: "alloc-1", ...body, state: "requested", revision: 1, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z" };
    stored.push(allocation);
    await route.fulfill({ status: 201, json: allocation });
  });

  await page.goto("/#/estavelles");
  await page.getByRole("button", { name: "Add estavelle" }).click();
  await page.getByRole("button", { name: "No, provision one for me" }).click();
  await expect(page.getByRole("heading", { name: "Allocate an estavelle" })).toBeVisible();

  await page.getByLabel("Name", { exact: true }).fill("denver");
  await page.getByLabel("Infrastructure connection", { exact: true }).selectOption(connection.id);
  await page.getByLabel("Location", { exact: true }).selectOption("us-west-2");
  await page.getByRole("checkbox", { name: "engineering" }).check();
  // Defaults to the most recently approved image, with no admin action needed.
  await expect(page.getByLabel("Version", { exact: true })).toHaveValue("v1.3.0");

  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);

  await page.getByRole("button", { name: "Review allocation" }).click();
  await expect(page.getByText("Version: v1.3.0.")).toBeVisible();
  await expect(page.getByText("Permitted groups: engineering.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Apply allocation" })).toBeDisabled();
  await page.getByRole("checkbox", { name: "I reviewed this allocation." }).check();
  await page.getByRole("button", { name: "Apply allocation" }).click();

  await expect(page.getByText("Estavelle allocation requested.", { exact: false })).toBeVisible();
  expect(created).toEqual([{ name: "denver", infra_connection_id: connection.id, location: "us-west-2", estavelle_transport: true, permitted_groups: [group.id], image: "v1.3.0" }]);
  await expect(page.getByRole("cell", { name: "denver" })).toBeVisible();
});

test("the version picker falls back to the connection default when deliberately cleared", async ({ page }) => {
  const created: unknown[] = [];
  await mockEstavelleServicesPage(page);
  await page.route("**/api/karst/v1/estavelle-allocations", async (route) => {
    if (route.request().method() === "GET") { await route.fulfill({ json: [] }); return; }
    created.push(route.request().postDataJSON());
    await route.fulfill({ status: 201, json: { id: "alloc-1", ...route.request().postDataJSON(), state: "requested", revision: 1 } });
  });

  await page.goto("/#/estavelles");
  await page.getByRole("button", { name: "Add estavelle" }).click();
  await page.getByRole("button", { name: "No, provision one for me" }).click();
  await page.getByLabel("Name", { exact: true }).fill("denver");
  await page.getByLabel("Infrastructure connection", { exact: true }).selectOption(connection.id);
  await page.getByLabel("Location", { exact: true }).selectOption("us-west-2");
  await page.getByRole("checkbox", { name: "engineering" }).check();
  await expect(page.getByLabel("Version", { exact: true })).toHaveValue("v1.3.0");

  await page.getByLabel("Version", { exact: true }).selectOption("");
  await page.getByRole("button", { name: "Review allocation" }).click();
  await expect(page.getByText("Version: Connection default.")).toBeVisible();
  await page.getByRole("checkbox", { name: "I reviewed this allocation." }).check();
  await page.getByRole("button", { name: "Apply allocation" }).click();

  await expect.poll(() => created).toEqual([{ name: "denver", infra_connection_id: connection.id, location: "us-west-2", estavelle_transport: true, permitted_groups: [group.id] }]);
});

test("a ready allocation offers deprovision; a requested one offers remove instead", async ({ page }) => {
  const ready = { id: "alloc-ready", name: "ready-host", infra_connection_id: connection.id, location: "us-west-2", permitted_groups: [group.id], state: "ready", revision: 4 };
  const requested = { id: "alloc-requested", name: "pending-host", infra_connection_id: connection.id, location: "us-west-2", permitted_groups: [group.id], state: "requested", revision: 1 };
  await mockEstavelleServicesPage(page);
  await page.route("**/api/karst/v1/estavelle-allocations", (route) => route.fulfill({ json: [ready, requested] }));

  let deprovisionBody: unknown;
  await page.route(`**/api/karst/v1/estavelle-allocations/${ready.id}/deprovision`, async (route) => {
    deprovisionBody = route.request().postDataJSON();
    await route.fulfill({ json: { ...ready, state: "revoking", revision: 5 } });
  });
  let deletedId: string | undefined;
  await page.route(`**/api/karst/v1/estavelle-allocations/${requested.id}**`, async (route) => {
    if (route.request().method() === "DELETE") { deletedId = requested.id; await route.fulfill({ status: 204 }); return; }
    await route.continue();
  });

  page.on("dialog", (dialog) => dialog.accept());
  await page.goto("/#/estavelles");

  const readyRow = page.getByRole("row", { name: /ready-host/ });
  // Scoped by Status's own class, not plain text: its label sits right
  // next to an aria-hidden icon glyph with no separator ("●Ready"), and
  // "ready-host" itself contains "ready" case-insensitively.
  await expect(readyRow.locator(".status-healthy")).toContainText("Ready");
  await expect(readyRow.getByRole("button", { name: "Deprovision" })).toBeVisible();
  await expect(readyRow.getByRole("button", { name: "Remove" })).toHaveCount(0);
  await readyRow.getByRole("button", { name: "Deprovision" }).click();
  await expect.poll(() => deprovisionBody).toEqual({ revision: 4, acknowledge_deprovision: true });

  const requestedRow = page.getByRole("row", { name: /pending-host/ });
  await expect(requestedRow.locator(".status-unknown")).toContainText("Requested");
  await expect(requestedRow.getByRole("button", { name: "Deprovision" })).toHaveCount(0);
  await requestedRow.getByRole("button", { name: "Remove" }).click();
  await expect.poll(() => deletedId).toBe(requested.id);
});

test("the table shows the running version and highlights Change version only when a newer approved image is known", async ({ page }) => {
  const outdated = { id: "alloc-outdated", name: "outdated-host", infra_connection_id: connection.id, location: "us-west-2", permitted_groups: [group.id], state: "ready", revision: 2, running_image: "ghcr.io/karst-net/karst-estavelle:v1.2.0" };
  const current = { id: "alloc-current", name: "current-host", infra_connection_id: connection.id, location: "us-west-2", permitted_groups: [group.id], state: "ready", revision: 3, running_image: "ghcr.io/karst-net/karst-estavelle:v1.3.0" };
  const digestPinned = { id: "alloc-digest", name: "digest-host", infra_connection_id: connection.id, location: "us-west-2", permitted_groups: [group.id], state: "ready", revision: 1, running_image: "ghcr.io/karst-net/karst-estavelle@sha256:2a67a89ec46b21c4cc1ced0344f33280b541342acaf8679ed16726fab4f81ab9" };
  const noImage = { id: "alloc-default", name: "default-host", infra_connection_id: connection.id, location: "us-west-2", permitted_groups: [group.id], state: "ready", revision: 1 };
  await mockEstavelleServicesPage(page);
  await page.route("**/api/karst/v1/estavelle-allocations", (route) => route.fulfill({ json: [outdated, current, digestPinned, noImage] }));

  await page.goto("/#/estavelles");

  const outdatedRow = page.getByRole("row", { name: /outdated-host/ });
  await expect(outdatedRow.getByRole("cell").nth(2)).toContainText("v1.2.0");
  await expect(outdatedRow.getByText("Update available: v1.3.0")).toBeVisible();
  await expect(outdatedRow.getByRole("button", { name: "Change version (update available)" })).toBeVisible();

  const currentRow = page.getByRole("row", { name: /current-host/ });
  await expect(currentRow.getByRole("cell").nth(2)).toContainText("v1.3.0");
  await expect(currentRow.getByText("Update available", { exact: false })).toHaveCount(0);
  await expect(currentRow.getByRole("button", { name: "Change version", exact: true })).toBeVisible();

  const digestRow = page.getByRole("row", { name: /digest-host/ });
  await expect(digestRow.getByRole("cell").nth(2)).toContainText("Digest-pinned (version unknown)");
  await expect(digestRow.getByText("Update available", { exact: false })).toHaveCount(0);

  const defaultRow = page.getByRole("row", { name: /default-host/ });
  await expect(defaultRow.getByRole("cell").nth(2)).toContainText("Connection default");
  await expect(defaultRow.getByText("Update available", { exact: false })).toHaveCount(0);

  // The dialog repeats the same clarified text rather than the raw image.
  await outdatedRow.getByRole("button", { name: "Change version (update available)" }).click();
  const dialog = page.getByLabel("Change estavelle version");
  await expect(dialog.getByText("Running version: v1.2.0", { exact: false })).toBeVisible();
  await expect(dialog.getByText("Update available: v1.3.0")).toBeVisible();
});

// Issue #562/ADR-0075's compatibility pre-check, surfaced in the console
// (issue #641): the "Change version" dialog offers the same four optional
// requires_*_schema fields a rollout component already has, and posts
// whichever ones were filled in alongside desired_image.
test("Change version posts declared compatibility requirements, omitting blank ones", async ({ page }) => {
  const ready = { id: "alloc-ready", name: "ready-host", infra_connection_id: connection.id, location: "us-west-2", permitted_groups: [group.id], state: "ready", revision: 5, running_image: "ghcr.io/karst-net/karst-estavelle:v1.2.0" };
  let replaceBody: unknown;
  await mockEstavelleServicesPage(page);
  await page.route("**/api/karst/v1/estavelle-allocations", (route) => route.fulfill({ json: [ready] }));
  await page.route(`**/api/karst/v1/estavelle-allocations/${ready.id}/replace`, async (route) => {
    replaceBody = route.request().postDataJSON();
    await route.fulfill({ json: { ...ready, desired_image: (replaceBody as { desired_image: string }).desired_image, replacement_state: "provisioning", revision: ready.revision + 1 } });
  });

  await page.goto("/#/estavelles");
  await page.getByRole("row", { name: /ready-host/ }).getByRole("button", { name: /Change version/ }).click();
  const dialog = page.getByLabel("Change estavelle version");
  await dialog.getByLabel("Desired image/version").selectOption("v1.3.0");
  await dialog.getByText("Compatibility requirements (optional)", { exact: true }).click();
  await dialog.getByLabel("Requires Estavelle lifecycle schema").fill("2");
  await dialog.getByLabel("Requires DNS-zone affinity schema").fill("1");
  // Aven ingress and exit availability are left blank deliberately.
  await dialog.getByRole("button", { name: "Start replacement" }).click();

  await expect.poll(() => replaceBody).toEqual({
    revision: ready.revision, desired_image: "v1.3.0",
    requires_estavelle_lifecycle_schema: 2, requires_dns_zone_affinity_schema: 1,
  });
  await expect(page.getByText("ready-host version replacement started.")).toBeVisible();
});

test("only resources already in Authorized Locations are offered", async ({ page }) => {
  const unauthorized = { code: "eu-west-1", name: "Europe (Ireland)", kind: "region", lat: 53.3498, lon: -6.2603 };
  await page.route("**/api/karst/v1/estavelles", (route) => route.fulfill({ json: [] }));
  await page.route("**/api/karst/v1/avens", (route) => route.fulfill({ json: avenInventory }));
  await page.route("**/api/groups", (route) => route.fulfill({ json: [group] }));
  await page.route("**/api/karst/v1/estavelle-services**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/publication")) { await route.fulfill({ json: { mode: "legacy" } }); return; }
    if (path.endsWith("/admission-targets")) { await route.fulfill({ json: [] }); return; }
    await route.fulfill({ json: [] });
  });
  await page.route("**/api/karst/v1/estavelle-allocations", (route) => route.fulfill({ json: [] }));
  await page.route("**/api/karst/v1/infrastructure-connections", (route) => route.fulfill({ json: [connection] }));
  // Two discovered regions; only one (resources[0]) is in Authorized Locations.
  await page.route(`**/api/karst/v1/infrastructure-connections/${connection.id}/resources`, (route) => route.fulfill({ json: [...resources, unauthorized] }));
  await page.route(`**/api/karst/v1/infrastructure-connections/${connection.id}/approved-images`, (route) => route.fulfill({ json: approvedImages }));
  await page.route("**/api/karst/v1/locations", (route) => route.fulfill({ json: authorizedLocations }));

  await page.goto("/#/estavelles");
  await page.getByRole("button", { name: "Add estavelle" }).click();
  await page.getByRole("button", { name: "No, provision one for me" }).click();
  await page.getByLabel("Infrastructure connection", { exact: true }).selectOption(connection.id);

  const location = page.getByLabel("Location", { exact: true });
  await expect(location.locator("option", { hasText: "US West (Oregon)" })).toHaveCount(1);
  await expect(location.locator("option", { hasText: "Europe (Ireland)" })).toHaveCount(0);
  await expect(page.getByText("Only locations already in Authorized Locations are offered.", { exact: false })).toBeVisible();
});

test("no infrastructure connections configured is explained, not a dead end", async ({ page }) => {
  await mockEstavelleServicesPage(page);
  await page.route("**/api/karst/v1/estavelle-allocations", (route) => route.fulfill({ json: [] }));
  await page.route("**/api/karst/v1/infrastructure-connections", (route) => route.fulfill({ json: [] }));
  await page.goto("/#/estavelles");
  await page.getByRole("button", { name: "Add estavelle" }).click();
  await page.getByRole("button", { name: "No, provision one for me" }).click();
  await expect(page.getByText("Add an infrastructure connection in Settings first.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Review allocation" })).toBeDisabled();
});
