// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { useState } from "react";
import { api } from "../api";
import { Failure } from "../common";
import { RootRenameDialog } from "./domains";
import { InfrastructureConnections } from "./infrastructure-connections";
import { Locations } from "./locations";
import { OverlayNetworkForm } from "./overlay-network";

type Step = "domain" | "network" | "groups" | "locations";

/** The console's actual first-run onboarding gate -- not to be confused
 *  with the Machines enrollment tab (the old "setup" route), which is the
 *  device-enrollment/invite flow and has nothing to do with account
 *  onboarding. main.tsx renders only this component, with no sidebar at
 *  all, until GET /firstrun reports completed=true. */
export function FirstRunWizard({ onComplete }: { onComplete: () => void }) {
  const [step, setStep] = useState<Step>("domain");
  const [renaming, setRenaming] = useState(false);
  const [domainSet, setDomainSet] = useState(false);
  const [finishing, setFinishing] = useState(false);
  const [finishError, setFinishError] = useState<string>();

  const finish = async () => {
    setFinishing(true); setFinishError(undefined);
    try { await api.completeFirstRun(); onComplete(); }
    catch (e) { setFinishError(e instanceof Error ? e.message : "Could not complete first-run setup."); }
    finally { setFinishing(false); }
  };

  // main.tsx already wraps this in the page's single-column shell and its
  // <main>, so this is a plain section: a second .shell here would put the
  // whole wizard in the 17rem sidebar column (#821).
  return <section className="firstrun" aria-labelledby="firstrun-title">
    <h1 id="firstrun-title">Welcome to Karst</h1>
    <p className="lede">Before anything else, let's set this account's default domain, its address range and a few starting groups. All of them can be changed later — this is just enough to get a usable account.</p>

    <ol className="steps">
      <li aria-current={step === "domain" ? "step" : undefined}>
        <h2>1. Default domain</h2>
        <p className="lede">Devices are addressed under this account's root domain, e.g. <code>device.yourcompany.example</code>. You can rename it later, but every device's name changes when you do.</p>
        {step === "domain" && (domainSet
          ? <>
            <p role="status">Default domain set.</p>
            <div className="actions"><button className="primary" onClick={() => setStep("network")}>Continue</button></div>
          </>
          : <div className="actions">
            <button className="primary" onClick={() => setRenaming(true)}>Set default domain</button>
            <button onClick={() => setStep("network")}>Skip for now</button>
          </div>)}
        {step !== "domain" && domainSet && <p role="status">Default domain set.</p>}
      </li>

      {step !== "domain" && <li aria-current={step === "network" ? "step" : undefined}>
        <h2>2. Overlay address range</h2>
        <p className="lede">Every device in this account gets an address from one private range. The default is inside <code>100.64.0.0/10</code>, which works unless your devices also run Tailscale, Headscale, NetBird or another VPN that uses that range — then pick one outside it. Choose now, before any device enrolls; it can be changed later from Settings, but every device is re-addressed when it is.</p>
        {step === "network" && <>
          <OverlayNetworkForm canEdit />
          <div className="actions">
            <button className="primary" onClick={() => setStep("groups")}>Continue</button>
          </div>
        </>}
      </li>}

      {(step === "groups" || step === "locations") && <li aria-current={step === "groups" ? "step" : undefined}>
        <h2>3. Initial groups</h2>
        <p className="lede">Groups are how access policy, routes, and DNS settings target a set of devices or users. Create a few to start with — "Admins" and "Engineering" are common choices, but name them however your organization thinks about itself.</p>
        {step === "groups" && <>
          <InitialGroups />
          <div className="actions">
            <button className="primary" onClick={() => setStep("locations")}>Continue</button>
          </div>
        </>}
      </li>}

      {step === "locations" && <li aria-current="step">
        <h2>4. Authorized locations</h2>
        <p className="lede">Estavelles are placed at an authorized location, so little else is useful until at least one exists. Add an infrastructure connection below (an AWS, Azure, or GCP account, a Kubernetes cluster, or a Nomad cluster) and at least one location from it — or finish setup now and do this later from Infrastructure Connections and Authorized Locations in the sidebar.</p>
        <InfrastructureConnections />
        <Locations />
        <div className="actions">
          <button className="primary" onClick={() => void finish()} disabled={finishing}>{finishing ? "Finishing…" : "Finish setup"}</button>
        </div>
        {finishError && <Failure message={finishError} retry={() => void finish()} />}
      </li>}
    </ol>

    {renaming && <RootRenameDialog initialSuffix="" onClose={() => setRenaming(false)} onCommitted={() => { setDomainSet(true); setRenaming(false); }} />}
  </section>;
}

/** A short editable list of group names, each created with [api.createGroup]
 *  on submit. Deliberately not a table/CRUD view like groups.tsx's own --
 *  this is a one-shot batch add for onboarding, not ongoing management.
 *  "Finish setup" above does not wait on this: creating initial groups is
 *  a convenience, not a precondition, so an admin can leave this empty and
 *  finish anyway. */
function InitialGroups() {
  const [names, setNames] = useState<string[]>(["Admins", "Engineering"]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [created, setCreated] = useState<string[]>();

  const setName = (index: number, value: string) => setNames((current) => current.map((n, i) => i === index ? value : n));
  const addRow = () => setNames((current) => [...current, ""]);
  const removeRow = (index: number) => setNames((current) => current.filter((_, i) => i !== index));

  const createAll = async () => {
    const wanted = names.map((n) => n.trim()).filter(Boolean);
    if (wanted.length === 0) { setCreated([]); return; }
    setBusy(true); setError(undefined);
    const ok: string[] = [];
    for (const name of wanted) {
      try { await api.createGroup(name); ok.push(name); }
      catch (e) { setError(`Could not create "${name}": ${e instanceof Error ? e.message : "unknown error"}`); break; }
    }
    setCreated(ok);
    setBusy(false);
  };

  if (created) return <p role="status">{created.length > 0 ? `Created: ${created.join(", ")}.` : "No groups created."}</p>;

  return <div>
    {names.map((name, index) => <div className="actions" key={index}>
      <input aria-label={`Group name ${index + 1}`} value={name} disabled={busy} onChange={(event) => setName(index, event.target.value)} placeholder="group name" />
      <button type="button" disabled={busy} onClick={() => removeRow(index)}>Remove</button>
    </div>)}
    <div className="actions">
      <button type="button" disabled={busy} onClick={addRow}>Add another group</button>
      <button className="primary" disabled={busy} onClick={() => void createAll()}>Create groups</button>
      <button disabled={busy} onClick={() => setCreated([])}>Skip for now</button>
    </div>
    {error && <Failure message={error} retry={() => void createAll()} />}
  </div>;
}
