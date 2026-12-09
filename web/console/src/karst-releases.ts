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
 * Fetched directly from GitHub's public Releases API: no backend
 * involvement, no auth needed for a public repo, and it is exactly the
 * same source the existing "Download Karst" link (Devices page,
 * machines.tsx) already points at.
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
