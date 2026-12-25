// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { CheckoutLink } from "./billing";

beforeEach(() => vi.stubGlobal("location", { href: "https://console.karst.test/#/billing" }));
afterEach(() => vi.unstubAllGlobals());

test("an https checkout URL becomes the checkout link", () => {
  const html = renderToStaticMarkup(<CheckoutLink url="https://checkout.paddle.test/pay?txn=abc" />);
  expect(html).toContain('href="https://checkout.paddle.test/pay?txn=abc"');
  expect(html).toContain('rel="noopener noreferrer"');
  expect(html).toContain("Continue to Paddle checkout");
});

test.each(["javascript:alert(document.cookie)", "data:text/html,<b>pay</b>", "http://checkout.paddle.test/pay"])("a %j checkout URL is not rendered as a link", (url) => {
  const html = renderToStaticMarkup(<CheckoutLink url={url} />);
  expect(html).not.toContain("<a");
  expect(html).not.toContain(url.replaceAll("<", "&lt;").replaceAll(">", "&gt;"));
  expect(html).toContain('role="alert"');
});
