// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { describe, expect, it } from "vitest";
import { spreadPositions } from "./noc-spread";

describe("spreadPositions", () => {
  it("leaves a component that is alone at its point exactly where it is", () => {
    const out = spreadPositions([{ key: "a", lat: 10, lon: 20 }, { key: "b", lat: 50, lon: 60 }], 3);
    expect(out.get("a")).toEqual([20, 10]);
    expect(out.get("b")).toEqual([60, 50]);
  });

  it("separates components declared at the same place so each can be clicked", () => {
    const out = spreadPositions([{ key: "a", lat: 39.3297, lon: -104.7386 }, { key: "b", lat: 39.3297, lon: -104.7386 }, { key: "c", lat: 39.3297, lon: -104.7386 }], 5);
    const points = ["a", "b", "c"].map((k) => out.get(k)!);
    expect(new Set(points.map((p) => p.join(","))).size).toBe(3);
  });

  it("puts a pair side by side, centred on the shared point", () => {
    const out = spreadPositions([{ key: "a", lat: 0, lon: 0 }, { key: "b", lat: 0, lon: 0 }], 4);
    const [a, b] = [out.get("a")!, out.get("b")!];
    expect(a[0]).toBeLessThan(0);
    expect(b[0]).toBeGreaterThan(0);
    expect(a[0] + b[0]).toBeCloseTo(0, 9);
    expect(a[1]).toBeCloseTo(b[1], 9);
  });

  it("keeps the same on-screen size at any zoom (fewer degrees when zoomed in)", () => {
    const at = (zoom: number) => {
      const out = spreadPositions([{ key: "a", lat: 0, lon: 0 }, { key: "b", lat: 0, lon: 0 }], zoom);
      return out.get("b")![0] - out.get("a")![0];
    };
    expect(at(4) / at(5)).toBeCloseTo(2, 6);
  });

  it("does not merge components that are merely nearby", () => {
    const out = spreadPositions([{ key: "a", lat: 10, lon: 20 }, { key: "b", lat: 10.01, lon: 20 }], 3);
    expect(out.get("a")).toEqual([20, 10]);
    expect(out.get("b")).toEqual([20, 10.01]);
  });
});
