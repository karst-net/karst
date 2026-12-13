// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { describe, expect, it } from "vitest";
import type { NocComponent } from "@karst-net/api-client";
import { componentLevel, loadLevel } from "./noc-status";

const base: NocComponent = { kind: "estavelle", id: "a", label: "a" };

describe("loadLevel", () => {
  it("is undefined when there is no sample, never healthy", () => {
    expect(loadLevel(undefined)).toBeUndefined();
    expect(loadLevel(null)).toBeUndefined();
  });
  it("switches at 70 and 90 percent", () => {
    expect(loadLevel(0)).toBe("healthy");
    expect(loadLevel(69.9)).toBe("healthy");
    expect(loadLevel(70)).toBe("warning");
    expect(loadLevel(89.9)).toBe("warning");
    expect(loadLevel(90)).toBe("danger");
  });
});

describe("componentLevel", () => {
  it("is unknown with no signal at all", () => {
    expect(componentLevel(base)).toBe("unknown");
  });
  it("is healthy when confirmed and lightly loaded", () => {
    expect(componentLevel({ ...base, health: "confirmed", cpu_percent: 3, mem_percent: 10 })).toBe("healthy");
  });
  it("takes the worst signal, so high memory beats a confirmed health", () => {
    expect(componentLevel({ ...base, health: "confirmed", cpu_percent: 3, mem_percent: 95 })).toBe("danger");
    expect(componentLevel({ ...base, health: "confirmed", cpu_percent: 75 })).toBe("warning");
  });
  it("keeps a switched-off component grey, neither healthy nor a warning", () => {
    expect(componentLevel({ ...base, health: "off" })).toBe("unknown");
  });
  it("does not let a missing health hide a real load reading", () => {
    expect(componentLevel({ ...base, cpu_percent: 92 })).toBe("danger");
    expect(componentLevel({ ...base, cpu_percent: 4 })).toBe("healthy");
  });
  it("treats a stale component as a warning even when idle", () => {
    expect(componentLevel({ ...base, health: "stale", cpu_percent: 1 })).toBe("warning");
  });
  it("lets a component's own alert raise it above its health", () => {
    expect(componentLevel({ ...base, kind: "bedrock", health: "confirmed", alert: "critical" })).toBe("danger");
    expect(componentLevel({ ...base, kind: "bedrock", health: "confirmed", alert: "warning" })).toBe("warning");
    expect(componentLevel({ ...base, kind: "bedrock", health: "confirmed" })).toBe("healthy");
  });
});
