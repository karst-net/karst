// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

/** A server-supplied URL that is safe to put in an `href` or navigate to, or
 *  `undefined` when it isn't. Allowed: an `https:` URL, or a URL that
 *  resolves to this page's own origin over this page's own scheme (a
 *  relative path like `/releases/karst.pkg`, which is also what keeps the
 *  `http://localhost` dev server working). Everything else is refused:
 *  `javascript:`, `data:`, `blob:`, `vbscript:`, plain `http:` to another
 *  host, and strings that don't parse. Parsing with `URL` also strips the
 *  leading whitespace and control characters browsers ignore, so
 *  " javascript:..." can't slip past a prefix check. Returns the parsed,
 *  absolute form so the browser follows exactly what was checked. */
export function safeLinkUrl(value: string | null | undefined, base: string | undefined = globalThis.location?.href): string | undefined {
  if (typeof value !== "string" || value.trim() === "") return undefined;
  let url: URL;
  try {
    url = base === undefined ? new URL(value) : new URL(value, base);
  } catch {
    return undefined;
  }
  if (url.protocol === "https:") return url.href;
  if (base !== undefined) {
    const page = new URL(base);
    if (url.protocol === page.protocol && url.origin === page.origin) return url.href;
  }
  return undefined;
}
