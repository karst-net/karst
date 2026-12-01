// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

/** Pulls a human-comparable release tag out of an allocation's
 * running_image, when the image names one at all.
 * "ghcr.io/karst-net/karst-estavelle:v0.1.0-rc.54" -> "v0.1.0-rc.54".
 * A digest-pinned image ("...@sha256:...", e.g. a replacement completed
 * against the connection's own default, or an allocation created directly
 * against the API rather than through this console's tag-only "Version"
 * picker) carries no comparable tag -- resolving one back to a release
 * would need the real per-connection image registry issue #561 tracks, not
 * something this stop-gap can do, so this deliberately returns undefined
 * rather than guessing. */
export function imageVersionTag(image: string | undefined): string | undefined {
  if (!image || image.includes("@sha256:")) return undefined;
  const tag = image.slice(image.lastIndexOf(":") + 1);
  return tag || undefined;
}

/** True only when `running` is a recognized tag that differs from
 * `latest` (recentKarstReleases' own newest-first list, see
 * karst-releases.ts) -- i.e. there is something to highlight. This is
 * "not the newest listed tag", not a real version-ordering comparison:
 * issue #561's own registry, not this stop-gap, is where that belongs.
 * Both undefined (no recognized running tag, or the release list hasn't
 * loaded) deliberately read as "no", never as a false "update available". */
export function updateAvailable(running: string | undefined, latest: string | undefined): boolean {
  return Boolean(running && latest && running !== latest);
}
