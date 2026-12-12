// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

export type Spreadable = { key: string; lat: number; lon: number };

// Pixels from the shared point to each fanned-out marker.
const baseRadiusPx = 14;
const perExtraPx = 4;

// Components declared at the same place would draw on top of each other, and
// a click would only ever reach the top one. This fans each such group out on
// a small circle around the shared point so every marker shows and can be
// clicked. The radius is in screen pixels, converted to degrees for the
// current zoom, so the fan keeps its size as the operator zooms; call it again
// on zoom. Components alone at their point are returned unmoved.
//
// Grouping is by position rounded to 3 decimals (about 110 m): "the same
// place" as an operator declared it, not merely near.
export function spreadPositions(items: Spreadable[], zoom: number): Map<string, [number, number]> {
  const groups = new Map<string, Spreadable[]>();
  for (const item of items) {
    const key = `${item.lat.toFixed(3)},${item.lon.toFixed(3)}`;
    const group = groups.get(key);
    if (group) group.push(item); else groups.set(key, [item]);
  }
  // MapLibre's world is 512 px wide at zoom 0.
  const degreesPerPixel = 360 / (512 * 2 ** zoom);
  const out = new Map<string, [number, number]>();
  for (const group of groups.values()) {
    if (group.length === 1) {
      out.set(group[0].key, [group[0].lon, group[0].lat]);
      continue;
    }
    const radius = baseRadiusPx + perExtraPx * (group.length - 2);
    // The centre is the group's mean position, so the fan stays around where
    // the components really are even when they differ by a few metres.
    const lat = group.reduce((sum, g) => sum + g.lat, 0) / group.length;
    const lon = group.reduce((sum, g) => sum + g.lon, 0) / group.length;
    // Longitude degrees cover less ground away from the equator; scale the
    // vertical offset the same way so the fan stays round on screen.
    const latScale = Math.cos((lat * Math.PI) / 180);
    group.forEach((item, index) => {
      // Start at the left so a pair sits side by side, leaving room below
      // each marker for its gauges.
      const angle = Math.PI + (2 * Math.PI * index) / group.length;
      out.set(item.key, [
        lon + Math.cos(angle) * radius * degreesPerPixel,
        lat + Math.sin(angle) * radius * degreesPerPixel * latScale,
      ]);
    });
  }
  return out;
}
