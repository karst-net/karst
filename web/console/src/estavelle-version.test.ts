// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test } from "vitest";
import { imageVersionTag, updateAvailable } from "./estavelle-version";

test("extracts the tag after the last colon", () => {
  expect(imageVersionTag("ghcr.io/karst-net/karst-estavelle:v0.1.0-rc.54")).toBe("v0.1.0-rc.54");
});

test("a digest-pinned image has no comparable tag", () => {
  expect(imageVersionTag("ghcr.io/karst-net/karst-estavelle@sha256:2a67a89ec46b21c4cc1ced0344f33280b541342acaf8679ed16726fab4f81ab9")).toBeUndefined();
});

test("blank (connection default) has no comparable tag", () => {
  expect(imageVersionTag(undefined)).toBeUndefined();
  expect(imageVersionTag("")).toBeUndefined();
});

test("update available only when both sides are known and differ", () => {
  expect(updateAvailable("v0.1.0-rc.54", "v0.1.0-rc.63")).toBe(true);
  expect(updateAvailable("v0.1.0-rc.63", "v0.1.0-rc.63")).toBe(false);
  expect(updateAvailable(undefined, "v0.1.0-rc.63")).toBe(false);
  expect(updateAvailable("v0.1.0-rc.54", undefined)).toBe(false);
});
