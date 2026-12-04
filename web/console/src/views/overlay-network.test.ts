// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { describe, expect, it } from "vitest";
import { suggestionsOutsideCGNAT } from "./overlay-network";

describe("suggestionsOutsideCGNAT", () => {
  it("offers the first /16 of each allowed range outside 100.64.0.0/10", () => {
    expect(suggestionsOutsideCGNAT(["100.64.0.0/10", "10.16.0.0/12", "172.29.0.0/16"])).toEqual(["10.16.0.0/16", "172.29.0.0/16"]);
  });

  it("offers nothing when the server allows only CGNAT space", () => {
    expect(suggestionsOutsideCGNAT(["100.64.0.0/10"])).toEqual([]);
    expect(suggestionsOutsideCGNAT(["100.96.0.0/12"])).toEqual([]);
  });

  it("skips ranges too narrow to hold a /16, and anything malformed", () => {
    expect(suggestionsOutsideCGNAT(["10.16.0.0/20", "nope", "100.0.0.0/8"])).toEqual([]);
  });
});
