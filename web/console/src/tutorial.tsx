// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { useState, type ReactNode } from "react";
import { api } from "./api";
import { useResource } from "./common";

/** Account-scoped, default-on. Every view that wraps its explanatory
 *  paragraph in [TutorialHint] shares one fetch of this setting rather than
 *  each re-requesting it, since `useResource` has no cross-component cache
 *  of its own. */
export function useTutorialMode() {
  const resource = useResource(() => api.tutorialMode().then((mode) => mode.enabled));
  return resource.value ?? false;
}

// Pages whose help the operator collapsed, for the rest of this browser
// session -- a view remounts on every navigation, and a hint someone already
// read should not spring back open each time they return to the page.
const collapsedHints = new Set<string>();

/** Wraps a page's "what is this, what does it talk to" explanation so the
 *  Settings toggle actually controls something instead of every view
 *  carrying its own always-on copy. Renders nothing while the setting is
 *  loading or off -- there is no flash of guidance text before it resolves,
 *  since `useTutorialMode` defaults to false until the fetch completes.
 *
 *  With the setting on, the help is shown by default and can be collapsed
 *  with its x button; collapsed, a small (?) button takes its place and
 *  brings it back. */
export function TutorialHint({ children }: { children: ReactNode }) {
  const enabled = useTutorialMode();
  const key = `${window.location.pathname}${window.location.hash}`;
  const [open, setOpen] = useState(() => !collapsedHints.has(key));
  if (!enabled) return null;
  const toggle = (next: boolean) => {
    if (next) collapsedHints.delete(key); else collapsedHints.add(key);
    setOpen(next);
  };
  return open
    ? <p className="lede tutorial-hint">{children} <button type="button" className="hint-toggle" aria-label="Hide help" title="Hide help" aria-expanded="true" onClick={() => toggle(false)}>×</button></p>
    : <button type="button" className="hint-toggle" aria-label="Show help" title="Show help" aria-expanded="false" onClick={() => toggle(true)}>?</button>;
}
