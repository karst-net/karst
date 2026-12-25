// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const routes = ["enroll", "domains", "machines", "access", "groups/compliance", "users", "identity-providers", "groups", "bedrock", "posture", "dns", "routes", "audit", "traffic-audit", "estavelles", "connections", "billing", "settings"];

for (const route of routes) {
  test(`${route} has no accessibility violations`, async ({ page }) => {
    await page.goto(`/#/${route}`);
    // The loading shell already has a main landmark; wait for route content.
    await expect(page.getByRole("main").getByRole("heading", { level: 2 }).first()).toBeVisible();
    const result = await new AxeBuilder({ page }).analyze();
    expect(result.violations).toEqual([]);
  });
}

// Regression for the account switcher's cross-tenant lookup 404ing on every
// page load because it was missing from the dev-mode API mock entirely.
test("the account switcher's cross-tenant lookup does not 404", async ({ page }) => {
  const responses: number[] = [];
  page.on("response", (response) => { if (response.url().includes("/me/tenancy-accounts")) responses.push(response.status()); });
  await page.goto("/#/domains");
  await expect(page.getByRole("main").getByRole("heading", { level: 2 }).first()).toBeVisible();
  expect(responses.length).toBeGreaterThan(0);
  expect(responses.every((status) => status === 200)).toBe(true);
});

const background = (page: Page) => page.evaluate(() => getComputedStyle(document.body).backgroundColor);

// Assert the page actually went dark before running axe against it. The
// previous version clicked a button that toggled a class no stylesheet
// matched, under Playwright's default light color scheme, and graded a white
// page as a passing dark mode.
for (const route of ["posture", "machines", "access"]) {
  test(`${route} renders dark and has no accessibility violations`, async ({ page }) => {
    await page.goto(`/#/${route}`);
    // The loading shell already has a main landmark; wait for route content.
    await expect(page.getByRole("main").getByRole("heading", { level: 2 }).first()).toBeVisible();
    const light = await background(page);
    await page.getByLabel("Theme").selectOption("dark");
    await expect.poll(() => background(page)).not.toBe(light);
    expect(await background(page)).toBe("rgb(19, 23, 22)");
    const result = await new AxeBuilder({ page }).analyze();
    expect(result.violations).toEqual([]);
  });
}

test("an explicit light choice overrides a dark system preference", async ({ page }) => {
  // The toggle has to win in both directions, or an admin on a dark desktop
  // cannot get a light console.
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/#/posture");
  expect(await background(page)).toBe("rgb(19, 23, 22)");
  await page.getByLabel("Theme").selectOption("light");
  expect(await background(page)).toBe("rgb(251, 248, 238)");
});

test("the theme choice survives a reload", async ({ page }) => {
  await page.goto("/#/posture");
  await page.getByLabel("Theme").selectOption("dark");
  await page.reload();
  await expect(page.getByLabel("Theme")).toHaveValue("dark");
  expect(await background(page)).toBe("rgb(19, 23, 22)");
});

test("posture opens on exceptions, worst first", async ({ page }) => {
  await page.goto("/#/posture");
  await expect(page.getByLabel("Show")).toHaveValue("exceptions");
  // Every non-compliant category, not just lattice-only: 2 stale + 4
  // lattice-only in the fixture, and no compliant sessions at all.
  await expect(page.locator("tbody tr")).toHaveCount(6);
  // innerText reflects text-transform: capitalize, so compare case-insensitively.
  const statuses = (await page.locator("tbody tr td:nth-child(3)").allInnerTexts()).map((text) => text.toLowerCase());
  expect(statuses.filter((text) => text.includes("stale"))).toHaveLength(2);
  expect(statuses.filter((text) => text.includes("lattice only"))).toHaveLength(4);
  expect(statuses.some((text) => text.includes("pq"))).toBe(false);
  expect(statuses[0]).toContain("stale");
});

test("access grants use group pickers and require review", async ({ page }) => {
  await page.goto("/#/access");
  await expect(page.getByRole("heading", {name:"Groups & access", exact:true})).toBeVisible();
  await expect(page.getByLabel("Policy document")).toHaveCount(0);
  await page.getByRole("button", {name:"Add access grant",exact:true}).click();
  await page.getByRole("textbox",{name:"Name",exact:true}).fill("Engineering web");
  await page.getByRole("group",{name:"Allowed groups",exact:true}).getByRole("checkbox",{name:"sre",exact:true}).check();
  await page.getByRole("group",{name:"Destination groups",exact:true}).getByRole("checkbox",{name:"engineering",exact:true}).check();
  await page.getByLabel("Ports",{exact:true}).selectOption("web");
  await page.getByRole("button",{name:"Review access changes",exact:true}).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog",{name:"Review access changes",exact:true})).toBeVisible();
  await expect(page.getByRole("button",{name:"Apply access changes",exact:true})).toBeDisabled();
  await page.getByRole("checkbox",{name:"I reviewed the access changes.",exact:true}).check();
  await page.getByRole("button",{name:"Apply access changes",exact:true}).click();
  await expect(page.getByRole("status")).toContainText("Access changes saved");
});

test("access defaults to no selected source or destination", async ({ page }) => {
  await page.goto("/#/groups/access");
  await page.getByRole("button",{name:"Add access grant",exact:true}).click();
  await expect(page.getByRole("button",{name:"Review access changes",exact:true})).toBeDisabled();
  await expect(page.getByRole("dialog").getByRole("checkbox",{checked:true})).toHaveCount(0);
});

test("a compliance guardrail requires a requirement set and review before it applies", async ({ page }) => {
  await page.goto("/#/groups/compliance");
  await expect(page.getByRole("heading", { name: "Groups & access", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add guardrail", exact: true })).toBeEnabled();

  await page.getByRole("button", { name: "Add requirement set", exact: true }).click();
  await page.getByRole("textbox", { name: "Set name", exact: true }).fill("min-os");
  await page.getByRole("textbox", { name: "Requirement ID", exact: true }).fill("min-os-version");
  await page.getByLabel("Requirement kind", { exact: true }).selectOption("minimum-os-version");
  await page.getByRole("textbox", { name: "Minimum version", exact: true }).fill("22.04");
  await page.getByRole("button", { name: "Add requirement", exact: true }).click();
  await page.getByRole("button", { name: "Save requirement set", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await page.getByRole("button", { name: "Add guardrail", exact: true }).click();
  await page.getByRole("textbox", { name: "Guardrail ID", exact: true }).fill("staging-web");
  await page.getByRole("textbox", { name: "Destination selector", exact: true }).fill("10.0.1.0/24");
  await page.getByLabel("Ports", { exact: true }).selectOption("web");
  await page.getByRole("checkbox", { name: "min-os", exact: true }).check();
  await page.getByRole("button", { name: "Save guardrail", exact: true }).click();

  await page.getByRole("button", { name: "Review guardrail changes", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Review guardrail changes", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Apply guardrail changes", exact: true })).toBeDisabled();
  await page.getByRole("checkbox", { name: "I reviewed the compiled guardrail changes for every device above.", exact: true }).check();
  await page.getByRole("button", { name: "Apply guardrail changes", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("Compliance guardrails saved");
});

test("setup requires a label, groups, and assignee and refuses issuance over HTTP", async ({ page }) => {
 await page.goto("/#/enroll");
 await expect(page.getByRole("button", { name: "Create invitation" })).toBeDisabled();
 await page.getByLabel("Device name").fill("Laptop");
 await page.getByRole("checkbox", { name: "sre", exact: true }).check();
 await expect(page.getByRole("button", { name: "Create invitation" })).toBeDisabled();
 await page.getByLabel("Assign to user").selectOption("user-sre");
 await page.getByRole("button", { name: "Create invitation" }).click();
 await expect(page.getByRole("alert")).toContainText("HTTPS");
});

// Invitation issuance, keyboard submission, reusable usage counts, and
// retained revocation records are covered in invitations.spec.ts.

test("a device can be renamed", async ({ page }) => {
  await page.goto("/#/machines");
  await page.locator("tbody tr").filter({ hasText: "sre-laptop" }).getByRole("button", { name: "Rename" }).click();
  await page.getByLabel("Device name", { exact: true }).fill("alice-laptop");
  await page.getByRole("button", { name: "Save name" }).click();
  await expect(page.getByRole("status")).toContainText("is now named alice-laptop");
  await expect(page.locator("tbody tr").filter({ hasText: "alice-laptop" })).toBeVisible();
});

// ADR-0032: sre-laptop is seeded already placed in engineering.acme
// (fixtures/karst-api.mjs), so this exercises both directions of the move,
// not just the empty-to-domain case.
test("a device's mesh domain can be shown and changed", async ({ page }) => {
  await page.goto("/#/machines");
  const row = page.locator("tbody tr").filter({ hasText: "sre-laptop" });
  await expect(row).toContainText("engineering.acme");
  await expect(row).toContainText("sre-laptop.engineering.acme");

  await row.getByRole("button", { name: "Move" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("reachable as");
  await expect(dialog.locator("code")).toHaveText("sre-laptop.engineering.acme.karst");
  await page.getByLabel("Domain", { exact: true }).selectOption("domain-acme");
  await expect(dialog.locator("code")).toHaveText("sre-laptop.acme.karst");
  await dialog.getByRole("button", { name: "Move", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("is now in acme");
  await expect(row).toContainText("sre-laptop.acme");
  await expect(row).not.toContainText("engineering.acme");

  // Move it to the explicit root using its stable ID.
  await row.getByRole("button", { name: "Move" }).click();
  await page.getByLabel("Domain", { exact: true }).selectOption("domain-root");
  await dialog.getByRole("button", { name: "Move", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("is now in karst");
  await expect(row).toContainText("karst");
  await expect(row.locator("code").first()).toHaveText("sre-laptop.karst");
});

test("adding a device opens the invitation flow", async ({ page }) => {
  await page.goto("/#/machines");
  await page.getByRole("button", { name: "Add Device" }).click();
  await expect(page.getByRole("heading", { name: "Add Device", exact: true })).toBeVisible();
  await expect(page).toHaveURL(/#\/machines\/add$/);
  await expect(page.getByRole("heading", { name: "Devices", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Devices", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("link", { name: "Add device", exact: true })).toHaveCount(0);
  await expect(page.getByLabel("Device name")).toBeVisible();
  await expect(page.getByLabel("Domain", { exact: true })).toHaveCount(1);
  await expect(page.getByText("No identity-provider login is needed to enroll.", { exact: false })).toBeVisible();
  await page.reload();
  await expect(page.getByLabel("Device name")).toBeVisible();
  await page.getByRole("button", { name: "View devices", exact: true }).click();
  await expect(page).toHaveURL(/#\/machines$/);
  await page.goBack();
  await expect(page.getByLabel("Device name")).toBeVisible();
  await page.goto("/#/enroll");
  await expect(page.getByRole("heading", { name: "Devices", exact: true })).toBeVisible();
  // "Add Device" is an action, not a view toggle: it carries no
  // aria-pressed, and neither view-toggle button is pressed while on it.
  await expect(page.getByRole("button", { name: "Add Device", exact: true })).not.toHaveAttribute("aria-pressed");
  await expect(page.getByRole("button", { name: "Manage", exact: true })).toHaveAttribute("aria-pressed", "false");
  await expect(page.getByRole("button", { name: "Status", exact: true })).toHaveAttribute("aria-pressed", "false");

});

test("a device's paths show sent/received totals, not just kind and endpoint", async ({ page }) => {
  await page.goto("/#/machines/status");
  await page.locator("tbody tr").filter({ hasText: "sre-laptop" }).getByRole("button", { name: "Paths" }).click();
  const row = page.locator("dialog[open] tbody tr").first();
  await expect(row).toContainText("relay");
  await expect(row).toContainText("1.2 MB");
  await expect(row).toContainText("7.3 MB");
});

// ADR-0055: self-reported evidence, never a pass/fail verdict -- the console
// has no compliance requirements to evaluate against yet.
test("a device's compliance dialog shows self-reported evidence with no pass/fail verdict", async ({ page }) => {
  await page.goto("/#/machines/status");
  await page.locator("tbody tr").filter({ hasText: "sre-laptop" }).getByRole("button", { name: "Compliance" }).click();
  const dialog = page.locator("dialog[open]");
  await expect(dialog).toContainText("linux");
  await expect(dialog).toContainText("ubuntu");
  await expect(dialog).toContainText("1.4.0");
  await expect(dialog).toContainText("22.04");
  await expect(dialog).toContainText("not a pass/fail verdict");
  await dialog.getByRole("button", { name: "Close" }).click();

  await page.locator("tbody tr").filter({ hasText: "prod-db-01" }).getByRole("button", { name: "Compliance" }).click();
  await expect(page.locator("dialog[open]")).toContainText("No compliance evidence has been reported");
});

test("the device filter narrows the list without hiding the count", async ({ page }) => {
  await page.goto("/#/machines");
  await page.getByLabel("Filter devices").fill("prod-db-01");
  await expect(page.locator("tbody tr")).toHaveCount(1);
  await page.getByLabel("Filter devices").fill("no-such-machine");
  await expect(page.getByRole("heading", { name: "No devices match that filter" })).toBeVisible();
});

test("a user can be edited and blocked", async ({ page }) => {
  await page.goto("/#/users");
  const row = page.locator("tbody tr").filter({ hasText: "sre@example.test" });

  await row.getByRole("button", { name: "Edit" }).click();
  await page.getByLabel("Edit role").selectOption("user");
  await page.getByRole("button", { name: "Save user" }).click();
  await expect(page.getByRole("status")).toContainText("was updated");
  await expect(row).toContainText("user");

  await row.getByRole("button", { name: "Block" }).click();
  await expect(page.getByRole("status")).toContainText("was blocked");
  await expect(row).toContainText("blocked");
  await expect(row.getByRole("button", { name: "Unblock" })).toBeVisible();
});

test("an external Keycloak identity provider connector can be added, edited and removed", async ({ page }) => {
  page.on("dialog", (dialog) => dialog.accept());
  await page.goto("/#/identity-providers");
  const seeded = page.locator("tbody tr").filter({ hasText: "Corporate SSO" });
  await expect(seeded).toContainText("Generic OIDC");

  await page.getByRole("button", { name: "Add identity provider" }).click();
  await page.getByLabel("Identity provider type").selectOption("okta");
  await page.getByLabel("Identity provider name").fill("Okta prod");
  await page.getByLabel("Identity provider issuer URL").fill("https://acme.okta.com");
  await page.getByLabel("Identity provider client ID").fill("okta-client-id");
  await page.getByLabel("Identity provider client secret").fill("okta-client-secret");
  await page.getByRole("button", { name: "Add identity provider" }).nth(1).click();
  await expect(page.getByRole("status")).toContainText("was added");
  const added = page.locator("tbody tr").filter({ hasText: "Okta prod" });
  await expect(added).toContainText("Okta");
  await expect(added).toContainText("okta-client-id");

  await added.getByRole("button", { name: "Edit" }).click();
  // Type is locked once created -- changing it mid-life would rewrite what
  // the connector actually is, not just rename it.
  await expect(page.getByLabel("Identity provider type")).toBeDisabled();
  await page.getByLabel("Identity provider name").fill("Okta production");
  await page.getByLabel("Identity provider client secret").fill("rotated-secret");
  await page.getByRole("button", { name: "Save identity provider" }).click();
  await expect(page.getByRole("status")).toContainText("was updated");
  await expect(page.locator("tbody tr").filter({ hasText: "Okta production" })).toBeVisible();

  await page.locator("tbody tr").filter({ hasText: "Okta production" }).getByRole("button", { name: "Remove" }).click();
  await expect(page.getByRole("status")).toContainText("was removed");
  await expect(page.locator("tbody tr").filter({ hasText: "Okta production" })).toHaveCount(0);
});

test("identity providers explain unsupported deployment configuration", async ({ page }) => {
  await setEmbeddedIdpEnabled(page, false);
  await page.goto("/#/identity-providers");
  await expect(page.getByRole("heading", { name: "Identity providers" })).toBeVisible();
  await expect(page.getByText("configured on the coordination server at startup", { exact: false })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add identity provider" })).toHaveCount(0);
});

test("the signed-in user cannot deprovision themselves", async ({ page }) => {
  await page.goto("/#/users");
  // Not a disabled button: a disabled control invites a second attempt. The row
  // says why there is nothing to press.
  const self = page.locator("tbody tr").filter({ hasText: "(you)" });
  await expect(self).toContainText("Current user");
  await expect(self.getByRole("button", { name: "Deprovision" })).toHaveCount(0);
});

// ADR-0032: domains organize devices into a naming hierarchy, and a domain's
// admin can delegate a subtree of it without an account-wide role.
test("a subdomain can be created, delegated, revoked and deleted", async ({ page }) => {
  page.on("dialog", (dialog) => dialog.accept());
  await page.goto("/#/domains");
  const rootRow = page.locator("tbody tr").filter({ hasText: "karst (root)" });
  await expect(rootRow).toBeVisible();
  await expect(rootRow.getByRole("button", { name: "Delete", exact: true })).toHaveCount(0);
  // Seeded by the mock: acme under the root and engineering under acme.
  await expect(page.locator("tbody tr").filter({ hasText: "acme" }).first()).toBeVisible();
  const engineeringRow = page.locator("tbody tr").filter({ hasText: "engineering" });
  await expect(engineeringRow).toContainText("engineering.acme");

  // Create a subdomain of engineering.
  await engineeringRow.getByRole("button", { name: "Add subdomain" }).click();
  await page.getByLabel("Domain label").fill("backend");
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("was created");
  const backendRow = page.locator("tbody tr").filter({ hasText: "backend.engineering.acme" });
  await expect(backendRow).toBeVisible();

  // Delegate the new subdomain to a seeded user, then revoke it.
  await backendRow.getByRole("button", { name: "Delegations" }).click();
  await expect(page.getByText("No one is delegated for this domain.")).toBeVisible();
  await page.getByLabel("Delegate to").selectOption({ label: "SRE operator (sre@example.test)" });
  await page.getByRole("button", { name: "Delegate", exact: true }).click();
  const delegationRow = page.locator("tbody tr").filter({ hasText: "SRE operator" });
  await expect(delegationRow).toBeVisible();
  await delegationRow.getByRole("button", { name: "Revoke" }).click();
  await expect(page.getByText("No one is delegated for this domain.")).toBeVisible();
  await page.getByRole("button", { name: "Close" }).click();

  // An empty leaf domain can be deleted; its now-childless parent can too.
  await backendRow.getByRole("button", { name: "Delete" }).click();
  await expect(page.getByRole("status")).toContainText("was deleted");
  await expect(page.locator("tbody tr").filter({ hasText: "backend.engineering.acme" })).toHaveCount(0);
});

test("the setup invitation form can target a device at a domain", async ({ page }) => {
  await page.goto("/#/enroll");
  await page.getByLabel("Device name").fill("domain-device");
  await page.getByRole("checkbox", { name: "sre", exact: true }).check();
  await page.getByLabel("Domain").selectOption("domain-engineering");
  await expect(page.getByText("It will resolve as")).toContainText("domain-device.engineering.acme.karst");
});

test("groups can be created and renamed, and provider groups cannot", async ({ page }) => {
  await page.goto("/#/groups");
  await page.getByRole("button", { name: "Create group" }).click();
  await page.getByLabel("Group name", { exact: true }).fill("contractors");
  await page.getByRole("button", { name: "Create group" }).nth(1).click();
  await expect(page.getByRole("status")).toContainText("was created");
  const row = page.locator("tbody tr").filter({ hasText: "contractors" });
  await row.getByRole("button", { name: "Rename" }).click();
  await page.getByLabel("New group name").fill("contractors-2026");
  await page.getByRole("button", { name: "Save name" }).click();
  await expect(page.locator("tbody tr").filter({ hasText: "contractors-2026" })).toBeVisible();
  // A group synchronized from an identity provider is a copy. Offering an
  // identity edit (rename/delete) for it would produce a rejection the admin
  // cannot act on -- but its NOC-map location is a Karst-owned annotation,
  // not an edit to the provider-synced record, so that control still shows.
  const provider = page.locator("tbody tr").filter({ hasText: "engineering" });
  await expect(provider).toContainText("Managed by the identity provider");
  await expect(provider.getByRole("button", { name: "Rename" })).toHaveCount(0);
  await expect(provider.getByRole("button", { name: "Delete" })).toHaveCount(0);
  await expect(provider.getByRole("button", { name: "Set location" })).toHaveCount(1);
  // Neither is the built-in All group editable.
  await expect(page.locator("tbody tr").filter({ hasText: "All" }).first()).toContainText("Built in");
});

test("a relay with a DNS name for an address is refused before it is sent", async ({ page }) => {
  await page.goto("/#/estavelles");
  await expect(page.getByRole("button", { name: "Add estavelle", exact: true })).toBeVisible();
  const rowsBefore = await page.locator("tbody tr").count();
  await page.getByRole("button", { name: "Add estavelle" }).click();
  await page.getByRole("button", { name: "Yes — register it" }).click();
  await page.getByLabel("Estavelle address").fill("relay.example.com:443");
  await page.getByLabel("TLS server name").fill("relay.example.com");
  await page.getByLabel("Estavelle identity key").fill("fixture-public-key");
  await page.getByRole("button", { name: "Add estavelle" }).nth(1).click();
  // karstd parses this with SocketAddr, which does not resolve. A name here is
  // not one bad relay — it is a netmap every node rejects in full.
  await expect(page.getByRole("alert")).toContainText("must be an IP address and port");
  await expect(page.locator("tbody tr")).toHaveCount(rowsBefore);
});

test("a relay can be added and removed", async ({ page }) => {
  await page.goto("/#/estavelles");
  await page.getByRole("button", { name: "Add estavelle" }).click();
  await page.getByRole("button", { name: "Yes — register it" }).click();
  await page.getByLabel("Estavelle address").fill("203.0.113.9:443");
  await page.getByLabel("TLS server name").fill("relay-new.example.test");
  await page.getByLabel("Estavelle identity key").fill("fixture-public-key-new");
  await page.getByLabel("Estavelle region").fill("ap-south");
  await page.getByRole("button", { name: "Add estavelle" }).nth(1).click();
  await expect(page.getByRole("status").filter({ hasText: "Endpoint registered" })).toBeVisible();
  await expect(page.getByLabel("Registered estavelle", { exact: true }).locator("option:checked")).toContainText("203.0.113.9:443");
  await page.getByRole("dialog").getByRole("button", { name: "Cancel", exact: true }).click();
  const row = page.locator("tbody tr").filter({ hasText: "203.0.113.9:443" });
  await expect(row).toBeVisible();
  page.on("dialog", (dialog) => dialog.accept());
  await row.getByRole("button", { name: "Endpoint details" }).click();
  await page.getByRole("button", { name: "Remove endpoint" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Estavelle endpoint removed" })).toContainText("Estavelle endpoint removed");
  await expect(page.locator("tbody tr").filter({ hasText: "203.0.113.9:443" })).toHaveCount(0);
});

test("a network route can be added, disabled and deleted", async ({ page }) => {
  await page.goto("/#/routes");
  await page.getByRole("button", { name: "Add Aven behavior" }).click();
  await page.getByLabel("Route identifier").fill("branch-office");
  await page.getByLabel("Route network (CIDR)").fill("192.168.40.0/24");
  await page.getByLabel("Routing groups").selectOption(["group-gateways"]);
  await page.getByLabel("Distribution groups").selectOption(["group-engineering"]);
  await page.getByLabel("Access-control groups").selectOption(["group-engineering"]);
  await page.getByRole("button", { name: "Add route" }).click();
  await expect(page.getByRole("status")).toContainText("was created");
  const row = page.locator("tbody tr").filter({ hasText: "branch-office" });
  await row.getByRole("button", { name: "Disable" }).click();
  await expect(row).toContainText("disabled");
  page.on("dialog", (dialog) => dialog.accept());
  await row.getByRole("button", { name: "Delete" }).click();
  await expect(page.getByRole("status")).toContainText("was deleted");
});

test("a route without a routing group is refused with the reason", async ({ page }) => {
  await page.goto("/#/routes");
  await page.getByRole("button", { name: "Add Aven behavior" }).click();
  await page.getByLabel("Route identifier").fill("nowhere");
  await page.getByLabel("Route network (CIDR)").fill("10.9.0.0/16");
  await page.getByLabel("Distribution groups").selectOption(["group-engineering"]);
  await page.getByRole("button", { name: "Add route" }).click();
  await expect(page.getByRole("status")).toContainText("at least one routing group");
});

test("a nameserver group cannot be both primary and domain-scoped", async ({ page }) => {
  await page.goto("/#/dns");
  await page.getByRole("button", { name: "Add nameserver group" }).click();
  await page.getByLabel("Nameserver group name").fill("split-brain");
  await page.getByLabel("Nameserver 1 IP").fill("10.0.0.53");
  await page.getByRole("button", { name: "Add group" }).click();
  // Not primary and no match domains: the group would never apply to anything.
  await expect(page.getByRole("status")).toContainText("at least one match domain");
  await page.getByLabel("Match domains").fill("corp.example.test");
  await page.getByRole("button", { name: "Add group" }).click();
  await expect(page.getByRole("status")).toContainText("was created");
  await expect(page.locator("tbody tr").filter({ hasText: "split-brain" })).toContainText("corp.example.test");
});

test("network lock can be lowered to advisory without an acknowledgment", async ({ page }) => {
  await page.goto("/#/bedrock");
  // Only enforcing can cut a machine off, so only enforcing needs the list
  // acknowledged. Requiring it to stand down would make the safe direction the
  // harder one, which is backwards during an incident.
  await page.getByRole("button", { name: "Turn off" }).click();
  await expect(page.getByRole("status")).toContainText("is off");
  await page.getByRole("button", { name: "Set advisory" }).click();
  await expect(page.getByRole("status")).toContainText("is advisory");
});

test("the network lock view shows the signed log and pending coverage", async ({ page }) => {
  await page.goto("/#/bedrock");
  await expect(page.getByRole("heading", { name: "Signed log" })).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: "node.sign" }).first()).toBeVisible();
  // The fixture has a signed authority entry and separately identifies the
  // uncovered node in the acknowledgment list; do not infer coverage from a
  // signing-row count.
  await expect(page.getByRole("row").filter({ hasText: "node-0002-karst-fixture-handle" })).toContainText("authority");
  await expect(page.getByText("node-0001-karst-fixture-handle")).toBeVisible();
});

test("Bedrock can export an offline audit-anchor request", async ({ page }) => {
  await page.goto("/#/bedrock");
  const exported = page.waitForRequest((request) => request.url().includes("/bedrock/audit-anchor/export"));
  await page.getByRole("button", { name: "Create and export audit-anchor request" }).click();
  await exported;
  await expect(page.getByRole("status")).toContainText("audit-anchor request");
});

test("the audit log filters, verifies and reports a broken chain", async ({ page }) => {
  await page.goto("/#/audit");
  await expect(page.locator("tbody tr")).toHaveCount(2);
  await page.getByLabel("Filter by actor").fill("user-sre");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.locator("tbody tr")).toHaveCount(1);
  await page.getByRole("button", { name: "Clear" }).click();
  await expect(page.locator("tbody tr")).toHaveCount(2);
  await page.getByRole("button", { name: "Verify chain" }).click();
  // The fixture's chain is deliberately broken. A console that rendered that as
  // anything less than an alarm would be worse than one with no verify button.
  await expect(page.getByRole("status")).toContainText("FAILED at sequence 42");
});

test("audit exports select the required server format", async ({ page }) => {
  await page.goto("/#/audit");
  const jsonExport = page.waitForRequest((request) => request.url().includes("/audit/export?format=json"));
  await page.getByRole("button", { name: "Export JSON" }).click();
  await jsonExport;
  await expect(page.getByRole("status")).toContainText("as JSON");
  const csvExport = page.waitForRequest((request) => request.url().includes("/audit/export?format=csv"));
  await page.getByRole("button", { name: "Export CSV" }).click();
  await csvExport;
  await expect(page.getByRole("status")).toContainText("as CSV");
});

test("a personal access token is shown once and can be revoked", async ({ page }) => {
  await page.goto("/#/settings");
  await page.getByRole("button", { name: "Create token" }).click();
  await page.getByLabel("Token name").fill("ci-deploy-2");
  await page.getByRole("button", { name: "Create token" }).nth(1).click();
  await expect(page.getByLabel("New personal access token")).toHaveValue("pat-fixture-secret");
  await expect(page.getByRole("status")).toContainText("not stored and will not be shown again");
  page.on("dialog", (dialog) => dialog.accept());
  await page.locator("tbody tr").filter({ hasText: "ci-deploy-2" }).getByRole("button", { name: "Revoke" }).click();
  await expect(page.getByRole("status")).toContainText("was revoked");
});

test("legacy access is retained and shown without an editable policy", async ({page}) => {
  await page.goto("/#/access");
  await expect(page.getByLabel("Existing access",{exact:true})).toContainText("tag:prod:22");
  await expect(page.getByLabel("Policy document")).toHaveCount(0);
});

test("Escape closes a create dialog without submitting it", async ({ page }) => {
  await page.goto("/#/groups");
  await page.getByRole("button", { name: "Create group" }).click();
  await page.getByLabel("Group name", { exact: true }).fill("abandoned");
  await page.keyboard.press("Escape");
  await expect(page.getByLabel("Group name", { exact: true })).toBeHidden();
  await expect(page.locator("tbody tr").filter({ hasText: "abandoned" })).toHaveCount(0);
});

test("device deprovisioning is keyboard accessible", async ({ page }) => {
  await page.goto("/#/machines");
  page.on("dialog", (dialog) => dialog.accept());
  const action = page.getByRole("button", { name: "Deprovision" }).first();
  await action.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("status")).toContainText("deprovisioned");
});

test("user deprovisioning surfaces the console result without a timing assertion", async ({ page }) => {
  // The console's responsibility is to issue the deprovision request and make
  // its result visible. Server-initiated session teardown and its 60-second
  // timed proof are owned by Phase 5 plan 08, not this mock-backed UI suite.
  await page.goto("/#/users");
  page.on("dialog", (dialog) => dialog.accept());
  const action = page.getByRole("button", { name: "Deprovision" }).first();
  await action.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("status")).toContainText("deprovisioned");
});

test("access history requires a reviewed change before restoration", async ({ page }) => {
  await page.goto("/#/access");
  await expect(page.getByRole("heading", { name: "Change history" })).toBeVisible();
  await page.getByRole("button",{name:"Review version 6",exact:true}).click();
  await expect(page.getByRole("dialog",{name:"Review access changes",exact:true})).toBeVisible();
  await expect(page.getByRole("button",{name:"Apply access changes",exact:true})).toBeDisabled();
  await page.getByRole("checkbox",{name:"I reviewed the access changes.",exact:true}).check();
  await page.getByRole("button",{name:"Apply access changes",exact:true}).click();
  await expect(page.getByRole("status")).toContainText("Access changes saved");
});

const uncovered = ["node-0001-karst-fixture-handle", "node-0049-karst-fixture-handle"];
const setUncovered = (page: Page, handles: string[]) =>
  page.request.put("http://127.0.0.1:4010/__mock__/bedrock/uncovered", { data: { uncovered_handles: handles } });
const resetFixture = (page: Page) =>
  page.request.put("http://127.0.0.1:4010/__mock__/fixture", { data: {} });
const setEmbeddedIdpEnabled = (page: Page, enabled: boolean) =>
  page.request.put("http://127.0.0.1:4010/__mock__/embedded-idp", { data: { enabled } });

test.afterEach(async ({ page }) => { await setUncovered(page, uncovered); await resetFixture(page); await setEmbeddedIdpEnabled(page, true); });

test("empty-account list views explain what happens next", async ({ page }) => {
  // Empty for this page's requests only. Emptying the shared mock also took
  // away the signed-in user from tests running in other workers (#836).
  await page.setExtraHTTPHeaders({ "x-mock-empty-account": "true" });
  for (const [route, title] of [["machines", "No devices yet"], ["users", "No users"], ["audit", "No audit events"], ["groups", "No groups"], ["estavelles", "No estavelles configured"], ["identity-providers", "No identity providers configured"]]) {
    await page.goto(`/#/${route}`);
    await expect(page.getByRole("heading", { name: title })).toBeVisible();
  }
});

test("network lock acknowledgment is keyboard accessible", async ({ page }) => {
  await page.goto("/#/bedrock");
  // The acknowledgment must be the server's uncovered set. sre-laptop is
  // healthy and online and uncovered; the stale nodes are covered. A console
  // deriving this list from posture would list the wrong machines here.
  await expect(page.getByRole("listitem").filter({ hasText: "sre-laptop" })).toBeVisible();
  await expect(page.getByRole("listitem")).toHaveCount(2);
  await page.getByLabel("I understand these devices may be cut off.").focus();
  await page.keyboard.press("Space");
  const action = page.getByRole("button", { name: "Enable network lock" });
  await action.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("status")).toContainText("enforcing");
});

test("network lock re-acknowledges when the cut-off set moves under it", async ({ page }) => {
  await page.goto("/#/bedrock");
  await page.getByLabel("I understand these devices may be cut off.").check();
  // A node enrolls, or a signature lands, after the admin read the list.
  await setUncovered(page, [...uncovered, "node-0017-karst-fixture-handle"]);
  await page.getByRole("button", { name: "Enable network lock" }).click();
  await expect(page.getByRole("status")).toContainText("changed while you were reviewing it");
  await expect(page.getByLabel("I understand these devices may be cut off.")).not.toBeChecked();
  await expect(page.getByRole("listitem")).toHaveCount(3);
  // Acknowledging the updated list succeeds without a reload.
  await page.getByLabel("I understand these devices may be cut off.").check();
  await page.getByRole("button", { name: "Enable network lock" }).click();
  await expect(page.getByRole("status")).toContainText("enforcing");
});

test("DNS settings save is keyboard accessible", async ({ page }) => {
  await page.goto("/#/dns");
  // Groups excluded from DNS management moved from a freeform text input to
  // a GroupPicker fieldset of checkboxes (c755a93), so the keyboard flow is
  // Tab+Space on a real group's checkbox rather than typing a group ID.
  await page.getByRole("group", { name: "Groups excluded from DNS management" }).getByRole("checkbox", { name: "sre" }).focus();
  await page.keyboard.press("Space");
  await page.getByRole("button", { name: "Save DNS settings" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("status")).toContainText("saved");
});
