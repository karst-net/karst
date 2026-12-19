// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

/** Recent karst-net/karst release tags, newest first. Issue #560's
 * "Change version" dropdown and the allocation-creation "Version" field
 * used to call this directly; since #561/ADR-0077, neither does anymore —
 * both now list the connection's own approved-image registry
 * (`api.approvedImages`) instead, which is what the server actually
 * validates `desired_image`/`image` against. This fetch's only remaining
 * caller is the "Approved images" admin dialog's own "Import from GitHub
 * release" convenience (infrastructure-connections.tsx): a prefill the
 * admin still reviews and can edit before approving, never something that
 * flows into provisioning directly.
 *
 * The Devices page's "Download Karst" link (machines.tsx) also uses it,
 * through `karstDownloadUrl`, to link the newest release.
 *
 * Fetched directly from GitHub's public Releases API: no backend
 * involvement, and no auth needed for a public repo. Pre-releases are
 * included: every release so far is one.
 */
export async function recentKarstReleases(): Promise<string[]> {
  const response = await fetch("https://api.github.com/repos/karst-net/karst/releases?per_page=15");
  if (!response.ok) throw new Error(`GitHub releases: ${response.status} ${response.statusText}`);
  const releases = await response.json() as Array<{ tag_name: string; draft: boolean; published_at: string | null }>;
  return releases
    .filter(release => !release.draft)
    .sort((a, b) => (b.published_at ?? "").localeCompare(a.published_at ?? ""))
    .map(release => release.tag_name);
}

/** Every release, the page the "Download Karst" link falls back to. */
export const KARST_RELEASES_URL = "https://github.com/karst-net/karst/releases";

/** The page for the newest release in `tags` (newest first, as
 * `recentKarstReleases` returns them), or every release when there is
 * none. Not GitHub's `releases/latest`: that never resolves to a
 * pre-release, so it 404s while every release is one (#765). */
export function karstDownloadUrl(tags: readonly string[]): string {
  return tags.length > 0 ? `${KARST_RELEASES_URL}/tag/${encodeURIComponent(tags[0])}` : KARST_RELEASES_URL;
}
