// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test } from "vitest";
import { safeLinkUrl } from "@karst-net/ui";

const page = "https://console.karst.test/billing#/billing";

test("https URLs pass through in their parsed form", () => {
  expect(safeLinkUrl("https://checkout.paddle.test/pay?txn=abc", page)).toBe("https://checkout.paddle.test/pay?txn=abc");
  expect(safeLinkUrl("HTTPS://Checkout.Paddle.test/pay", page)).toBe("https://checkout.paddle.test/pay");
});

test("relative paths resolve to this page's origin", () => {
  expect(safeLinkUrl("/releases/karst-1.0.pkg", page)).toBe("https://console.karst.test/releases/karst-1.0.pkg");
  expect(safeLinkUrl("karst.msi", "https://portal.karst.test/portal/")).toBe("https://portal.karst.test/portal/karst.msi");
});

test("same-origin plain http works for the local dev server, other http hosts do not", () => {
  const dev = "http://localhost:5173/";
  expect(safeLinkUrl("/releases/karst.pkg", dev)).toBe("http://localhost:5173/releases/karst.pkg");
  expect(safeLinkUrl("http://localhost:5173/x", dev)).toBe("http://localhost:5173/x");
  expect(safeLinkUrl("http://evil.test/x", dev)).toBeUndefined();
  expect(safeLinkUrl("http://checkout.paddle.test/pay", page)).toBeUndefined();
});

test.each([
  "javascript:alert(document.domain)",
  "JavaScript:alert(1)",
  " \tjavascript:alert(1)",
  "java\nscript:alert(1)",
  "\u0000javascript:alert(1)",
  "data:text/html,<script>alert(1)</script>",
  "vbscript:msgbox(1)",
  "blob:https://console.karst.test/0f8a3c1e-6c1f-4f7e-9f61-1d2b6c1b7a90",
  "file:///etc/passwd",
  "ftp://files.karst.test/karst.pkg",
])("refuses %j", (value) => {
  expect(safeLinkUrl(value, page)).toBeUndefined();
});

test("empty, missing and unparseable values are refused", () => {
  expect(safeLinkUrl(undefined, page)).toBeUndefined();
  expect(safeLinkUrl(null, page)).toBeUndefined();
  expect(safeLinkUrl("", page)).toBeUndefined();
  expect(safeLinkUrl("   ", page)).toBeUndefined();
  expect(safeLinkUrl("https://", page)).toBeUndefined();
});

test("without a page to resolve against, only absolute https is allowed", () => {
  expect(safeLinkUrl("https://checkout.paddle.test/pay", undefined)).toBe("https://checkout.paddle.test/pay");
  expect(safeLinkUrl("/releases/karst.pkg", undefined)).toBeUndefined();
  expect(safeLinkUrl("javascript:alert(1)", undefined)).toBeUndefined();
});
