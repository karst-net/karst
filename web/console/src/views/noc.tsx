// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// The NOC view, Phase 1a (#241, ADR-0046/ADR-0047), extended to ADR-0046
// §1's full component list plus the admin-authorized "possible locations"
// registry: a map of every estavelle, exit-node/subnet-router aven group,
// and the account's control-plane/Bedrock declared locations, each colored
// by health where it has one, plus every
// authorized-but-possibly-unoccupied location as a hollow marker. History,
// current rate and utilization are Phase 1b (ADR-0047 §1/§3/§4) -- this
// page shows only what ADR-0021's existing telemetry already carries, drawn
// on a map instead of a table.
import { useEffect, useRef, useState } from "react";
import { LngLatBounds, Map as MapLibreMap, Marker, setWorkerUrl, type GeoJSONSource, type MapGeoJSONFeature, type MapLayerMouseEvent } from "maplibre-gl";
import "maplibre-gl/dist/maplibre-gl.css";
import workerUrl from "maplibre-gl/dist/maplibre-gl-worker.mjs?url";
import type { Location as NocLocation, MetricStat, NocComponent, Estavelle } from "@karst-net/api-client";
import { Dialog, Observed, Status, type StatusState } from "@karst-net/ui";
import { api } from "../api";
import { Failure, formatBytes, useResource, usePolledResource } from "../common";
import { TutorialHint } from "../tutorial";
import { componentLevel, dangerAtPercent, loadLevel, warnAtPercent } from "../noc-status";
import { spreadPositions } from "../noc-spread";

// maplibre-gl resolves its worker's own URL at runtime relative to wherever
// its *own* module ends up being served from -- but that resolution is a
// dynamic template, not a literal relative path, so Vite's static-asset
// analysis never sees it as a worker chunk to copy into the build. Left
// alone, the worker 404s in production ("Worker failed to load"), even
// though the map otherwise renders. The `?url` import above is a literal
// Vite CAN see, so it copies/hashes the file and gives us the real URL to
// hand to maplibre-gl's own override instead of letting it guess.
setWorkerUrl(workerUrl);

// ADR-0047 §3: polling, not push, for Phase 1a. 30s matches Prometheus's own
// typical scrape cadence, named there as the reference point.
const pollIntervalMs = 30_000;

// Bundled Natural Earth public-domain boundaries; see public/noc-boundaries.md.
const worldOutlineURL = "/noc-world-outline.geojson";
const provinceBordersURL = "/noc-state-province-borders.geojson";

// Resolved once at map construction, matching policy-editor.tsx's own reason
// for doing this: a WebGL paint property takes a literal color, not CSS
// var(...), so the design tokens have to be read out of computed style here
// rather than written as a hex literal (which the project's own eslint rule
// would reject anyway).
function token(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

// kindGlyph/kindLabel/kindChartToken are ADR-0046 §1's full component list,
// in the dataviz skill's own fixed categorical order (see tokens/theme.css's
// own --chart-1..--chart-5 comment for why the order and the past-three-slot
// tradeoff are deliberate). Shape is the primary way a marker's kind reads
// at a glance -- the same plain-text-glyph convention
// @karst-net/ui's own <Status> already uses for health (●/▲/■/?) -- and
// color is a secondary channel on top of it, never the only cue: every
// glyph here is also always paired with its color in the legend, which is
// what makes the chart-4/chart-5 slots' relaxed CVD floor acceptable for
// this use (see the token comment).
const kindGlyph: Record<string, string> = { estavelle: "●", route: "▲", control_plane: "■", bedrock: "★" };
const kindLabel: Record<string, string> = { estavelle: "Estavelle", route: "Exit/subnet aven", control_plane: "Control plane", bedrock: "Bedrock" };
const kindChartToken: Record<string, string> = { estavelle: "--chart-1", route: "--chart-3", control_plane: "--chart-4", bedrock: "--chart-5" };
const kinds = Object.keys(kindGlyph);

const healthState = (health?: string): StatusState => health === "confirmed" ? "healthy" : health === "stale" ? "warning" : "unknown";

// ADR-0078's current-snapshot CPU/mem -- `null`/absent (never `0`) means
// "not yet known this tick", not "idle", so this renders that case as "—"
// rather than a misleading 0.0%.
const formatPercent = (value?: number | null): string => value == null ? "—" : `${value.toFixed(1)}%`;

// ADR-0079's trend windows, shortest first. The server keys a component's
// `trends` by these names.
const trendWindows = [
  { id: "5m", label: "5 min" },
  { id: "30m", label: "30 min" },
  { id: "4h", label: "4 hours" },
  { id: "1d", label: "1 day" },
] as const;
type TrendWindow = typeof trendWindows[number]["id"];

// "min / mean / max", with the sample count on hover so a window that has
// barely filled (a freshly restarted reporter) reads as such. "—" when the
// window has nothing for this metric.
function formatTrend(stat: MetricStat | undefined, format: (value: number) => string) {
  if (!stat) return "—";
  return <span title={`${stat.n} sample${stat.n === 1 ? "" : "s"}`}>{format(stat.min)} / {format(stat.mean)} / {format(stat.max)}</span>;
}
const formatRate = (bytesPerSecond: number) => bytesPerSecond < 1024 ? `${bytesPerSecond.toFixed(1)} B/s` : `${formatBytes(bytesPerSecond)}/s`;

// One-line current-snapshot summary shown under a marker and in the metrics
// table. Only the values actually known appear (an absent CPU/mem is never
// shown as 0); empty when the component reports none of them.
function metricsText(component: NocComponent): string {
  const parts: string[] = [];
  if (component.cpu_percent != null) parts.push(`CPU ${formatPercent(component.cpu_percent)}`);
  if (component.mem_percent != null) parts.push(`Mem ${formatPercent(component.mem_percent)}`);
  if (component.bytes != null) parts.push(formatBytes(component.bytes));
  return parts.join(" · ");
}

// Matches the Estavelles page's own mapping (views/estavelle-services.tsx) -- the drill-down
// dialog for an estavelle shows the same health ADR-0021 already derives, not a
// second opinion on it. Only estavelles carry this richer, telemetry-backed
// shape; every other kind's detail comes straight from the NocComponent
// already in hand.
const estavelleHealthState = (estavelle: Estavelle): StatusState =>
  estavelle.health.admission_state === "confirmed" ? "healthy" : estavelle.health.admission_state === "stale" ? "warning" : "unknown";

function componentFeature(component: NocComponent, position: [number, number]) {
  return {
    type: "Feature" as const,
    properties: { id: component.id, kind: component.kind, health: componentLevel(component), label: component.label },
    geometry: { type: "Point" as const, coordinates: position },
  };
}

const componentKey = (component: NocComponent) => `${component.kind}/${component.id}`;

function locationFeature(location: NocLocation) {
  return {
    type: "Feature" as const,
    properties: { id: location.id, label: location.label || "" },
    geometry: { type: "Point" as const, coordinates: [location.lon, location.lat] },
  };
}

export function Noc() {
  const resource = usePolledResource(api.nocComponents, pollIntervalMs);
  const locations = useResource(api.locations);
  const container = useRef<HTMLDivElement>(null);
  const map = useRef<MapLibreMap>(undefined);
  const metricMarkers = useRef<Marker[]>([]);
  // The latest draw of the map's component layers, so a zoom (which changes
  // how far colocated markers fan out) can redraw without a new poll.
  const redraw = useRef<() => void>(undefined);
  // Which of the map and the metrics table has the page's space. "split"
  // keeps both, with the table capped and scrolling so the map stays large.
  const [view, setView] = useState<"split" | "map" | "table">("split");
  const [trendWindow, setTrendWindow] = useState<TrendWindow>("5m");
  const mapReady = useRef(false);
  // A fixed default center/zoom is as likely to show an empty ocean as any
  // component -- a fleet concentrated in one region (or, worse, split
  // across two) can sit entirely outside an arbitrary initial viewport. Fit
  // once, to whatever the first poll actually contains, then leave the
  // operator's own pan/zoom alone on every poll after that.
  const didInitialFit = useRef(false);
  const [selected, setSelected] = useState<{ kind: string; id: string; component?: NocComponent; estavelle?: Estavelle; error?: string }>();

  // Mount-once: construct the map and its static layers. Component data is
  // pushed in via the effects below, the same construct-once/update-via-ref
  // split policy-editor.tsx uses for CodeMirror.
  useEffect(() => {
    if (!container.current) return;
    const instance = new MapLibreMap({
      container: container.current,
      style: {
        version: 8,
        projection: { type: "globe" },
        sources: {},
        layers: [{ id: "background", type: "background", paint: { "background-color": token("--surface") } }],
      },
      center: [10, 25],
      zoom: 1.2,
      attributionControl: false,
    });
    map.current = instance;
    // Layout changes can resize the map independently of a window resize
    // (for example, expanding the location list or the map description).
    const resizeObserver = new ResizeObserver(() => instance.resize());
    resizeObserver.observe(container.current);
    instance.on("load", () => {
      instance.addSource("world", { type: "geojson", data: worldOutlineURL });
      instance.addLayer({ id: "world-fill", type: "fill", source: "world", paint: { "fill-color": token("--surface-raised") } });
      instance.addSource("state-province-borders", { type: "geojson", data: provinceBordersURL });
      instance.addLayer({
        id: "state-province-borders", type: "line", source: "state-province-borders",
        paint: {
          "line-color": token("--muted"), "line-opacity": 0.65,
          "line-width": ["interpolate", ["linear"], ["zoom"], 0, 0.4, 5, 1],
          "line-dasharray": [3, 3],
        },
      });
      // Draw country outlines last so solid national borders remain dominant.
      instance.addLayer({
        id: "national-borders", type: "line", source: "world",
        paint: { "line-color": token("--muted"), "line-width": 1.2 },
      });

      // Estavelles: clustered, exactly as Phase 1a shipped it -- untouched
      // except for the added glyph layer, which carries this marker's kind
      // the same secondary-channel way every other kind below does.
      instance.addSource("estavelles", { type: "geojson", data: { type: "FeatureCollection", features: [] }, cluster: true, clusterRadius: 40 });
      instance.addLayer({
        id: "estavelle-clusters", type: "circle", source: "estavelles", filter: ["has", "point_count"],
        paint: { "circle-color": token("--accent"), "circle-radius": ["step", ["get", "point_count"], 14, 10, 18, 50, 24] },
      });
      instance.addLayer({
        id: "estavelle-cluster-count", type: "symbol", source: "estavelles", filter: ["has", "point_count"],
        layout: { "text-field": "{point_count_abbreviated}", "text-size": 12 },
        paint: { "text-color": token("--accent-text") },
      });
      instance.addLayer({
        id: "estavelle-points", type: "circle", source: "estavelles", filter: ["!", ["has", "point_count"]],
        paint: {
          "circle-radius": 7,
          "circle-stroke-width": 1,
          "circle-stroke-color": token("--surface"),
          "circle-color": ["match", ["get", "health"], "healthy", token("--success"), "warning", token("--warning"), "danger", token("--danger"), token("--muted")],
        },
      });
      instance.addLayer({
        id: "estavelle-glyph", type: "symbol", source: "estavelles", filter: ["!", ["has", "point_count"]],
        layout: { "text-field": kindGlyph.estavelle, "text-size": 10, "text-allow-overlap": true },
        paint: { "text-color": token(kindChartToken.estavelle) },
      });

      // Every other component kind (ADR-0046 §1): one shared source, not
      // clustered -- route/control_plane/bedrock are infrastructure, never
      // numerous enough in one deployment to need it the way a
      // client-peer-scale fleet of estavelles can be.
      instance.addSource("components", { type: "geojson", data: { type: "FeatureCollection", features: [] } });
      instance.addLayer({
        id: "component-points", type: "circle", source: "components",
        paint: {
          "circle-radius": 7,
          "circle-stroke-width": 2,
          "circle-stroke-color": ["match", ["get", "kind"], "route", token(kindChartToken.route), "control_plane", token(kindChartToken.control_plane), "bedrock", token(kindChartToken.bedrock), token("--border")],
          "circle-color": ["match", ["get", "health"], "healthy", token("--success"), "warning", token("--warning"), "danger", token("--danger"), token("--muted")],
        },
      });
      instance.addLayer({
        id: "component-glyph", type: "symbol", source: "components",
        layout: {
          "text-field": ["match", ["get", "kind"], "route", kindGlyph.route, "control_plane", kindGlyph.control_plane, "bedrock", kindGlyph.bedrock, "?"],
          "text-size": 10, "text-allow-overlap": true,
        },
        paint: { "text-color": ["match", ["get", "kind"], "route", token(kindChartToken.route), "control_plane", token(kindChartToken.control_plane), "bedrock", token(kindChartToken.bedrock), token("--text")] },
      });

      // Authorized-but-possibly-unoccupied locations: always rendered,
      // independent of whether any component is actually there. Hollow
      // (fill matches the surface, only the stroke shows) and permanently
      // neutral -- this is a single category, not one of the five kinds
      // above, and nothing is deployed there to have a health.
      instance.addSource("locations", { type: "geojson", data: { type: "FeatureCollection", features: [] } });
      instance.addLayer({
        id: "location-points", type: "circle", source: "locations",
        paint: { "circle-radius": 6, "circle-color": token("--surface"), "circle-stroke-width": 2, "circle-stroke-color": token("--border") },
      });
      instance.addLayer({
        id: "location-glyph", type: "symbol", source: "locations",
        layout: { "text-field": "○", "text-size": 10, "text-allow-overlap": true },
        paint: { "text-color": token("--muted") },
      });

      for (const layer of ["estavelle-points", "estavelle-clusters", "component-points"]) {
        instance.on("mouseenter", layer, () => { instance.getCanvas().style.cursor = "pointer"; });
        instance.on("mouseleave", layer, () => { instance.getCanvas().style.cursor = ""; });
      }
      instance.on("click", "estavelle-points", (event: MapLayerMouseEvent) => {
        const id = event.features?.[0]?.properties?.id as string | undefined;
        if (id) setSelected({ kind: "estavelle", id });
      });
      instance.on("click", "estavelle-clusters", (event: MapLayerMouseEvent) => {
        const feature: MapGeoJSONFeature | undefined = event.features?.[0];
        const clusterId = feature?.properties?.cluster_id as number | undefined;
        const source = instance.getSource("estavelles") as GeoJSONSource | undefined;
        if (clusterId === undefined || !source || feature?.geometry.type !== "Point") return;
        source.getClusterExpansionZoom(clusterId).then((zoom) => {
          instance.easeTo({ center: feature.geometry.type === "Point" ? (feature.geometry.coordinates as [number, number]) : undefined, zoom });
        }).catch(() => { /* best-effort zoom; a failed expansion just leaves the view as it was */ });
      });
      instance.on("click", "component-points", (event: MapLayerMouseEvent) => {
        const id = event.features?.[0]?.properties?.id as string | undefined;
        const kind = event.features?.[0]?.properties?.kind as string | undefined;
        if (id && kind) setSelected({ kind, id });
      });
      instance.on("zoomend", () => redraw.current?.());
      mapReady.current = true;
    });
    return () => { resizeObserver.disconnect(); mapReady.current = false; instance.remove(); map.current = undefined; };
  }, []);

  const components = resource.value ?? [];
  const placed = components.filter((component) => component.location);
  const unplaced = components.filter((component) => !component.location);
  const authorized = locations.value ?? [];

  // Fits the view once, to whatever the first poll of *either* resource
  // actually contains -- a fleet concentrated in one region, or a set of
  // authorized-but-unoccupied locations on another continent, can each sit
  // entirely outside an arbitrary initial viewport, and the two load
  // independently (one is an estavelle/component poll, the other an admin
  // registry fetch). Takes the current snapshot of both every time either
  // effect below calls it, so whichever loads first does not fit a bounds
  // that then ignores the other arriving later.
  function tryInitialFit() {
    if (didInitialFit.current || !map.current) return;
    if (placed.length === 0 && authorized.length === 0) return;
    didInitialFit.current = true;
    let bounds = placed.reduce((acc, component) => acc.extend([component.location!.lon, component.location!.lat]), new LngLatBounds());
    bounds = authorized.reduce((acc, location) => acc.extend([location.lon, location.lat]), bounds);
    map.current.fitBounds(bounds, { padding: 48, maxZoom: 6, duration: 0 });
  }

  // Pushes the latest poll into the already-constructed map. Guarded on
  // mapReady because the "load" event (and so every source below) may not
  // exist yet the first time data arrives -- the two are racing, not
  // sequenced, since one is a network fetch and the other is WebGL init.
  useEffect(() => {
    if (!mapReady.current || !map.current) return;
    const instance = map.current;
    const draw = () => {
      // Components declared at the same place are fanned out so each shows and
      // can be clicked (see noc-spread.ts); alone, a component stays put.
      const positions = spreadPositions(placed.map((c) => ({ key: componentKey(c), lat: c.location!.lat, lon: c.location!.lon })), instance.getZoom());
      const at = (c: NocComponent) => positions.get(componentKey(c)) ?? [c.location!.lon, c.location!.lat] as [number, number];
      const estavelleSource = instance.getSource("estavelles") as GeoJSONSource | undefined;
      estavelleSource?.setData({ type: "FeatureCollection", features: placed.filter((c) => c.kind === "estavelle").map((c) => componentFeature(c, at(c))) });
      const componentSource = instance.getSource("components") as GeoJSONSource | undefined;
      componentSource?.setData({ type: "FeatureCollection", features: placed.filter((c) => c.kind !== "estavelle").map((c) => componentFeature(c, at(c))) });

      // Always-visible status: two small gauges under each placed component
      // that reports CPU or memory, coloured by the same thresholds as the
      // marker. DOM markers rather than a symbol layer because the map style
      // carries no glyph source for MapLibre text rendering. Exact figures are
      // in the tooltip and the table.
      for (const marker of metricMarkers.current) marker.remove();
      metricMarkers.current = [];
      for (const component of placed) {
        const gauges = ([["CPU", component.cpu_percent], ["Mem", component.mem_percent]] as const).filter(([, value]) => value != null);
        if (gauges.length === 0) continue;
        const element = document.createElement("div");
        element.className = "noc-gauges";
        element.title = metricsText(component);
        element.setAttribute("role", "img");
        element.setAttribute("aria-label", metricsText(component));
        for (const [name, value] of gauges) {
          const gauge = document.createElement("span");
          gauge.className = "noc-gauge";
          gauge.dataset.level = loadLevel(value) ?? "unknown";
          const caption = document.createElement("span");
          caption.textContent = name;
          const bar = document.createElement("span");
          bar.className = "noc-gauge-bar";
          const fill = document.createElement("i");
          fill.style.width = `${Math.max(2, Math.min(100, value ?? 0))}%`;
          bar.append(fill);
          gauge.append(caption, bar);
          element.append(gauge);
        }
        metricMarkers.current.push(new Marker({ element, anchor: "top", offset: [0, 10] })
          .setLngLat(at(component)).addTo(instance));
      }
    };
    redraw.current = draw;
    draw();
    tryInitialFit();
  }, [resource.value]);

  useEffect(() => {
    if (!mapReady.current || !map.current) return;
    const source = map.current.getSource("locations") as GeoJSONSource | undefined;
    source?.setData({ type: "FeatureCollection", features: authorized.map(locationFeature) });
    tryInitialFit();
  }, [locations.value]);

  useEffect(() => {
    if (!selected || selected.kind !== "estavelle") return;
    let active = true;
    api.nocEstavelle(selected.id).then((value) => { if (active) setSelected({ kind: "estavelle", id: selected.id, estavelle: value }); })
      .catch((error: Error) => { if (active) setSelected({ kind: "estavelle", id: selected.id, error: error.message }); });
    return () => { active = false; };
  }, [selected?.kind, selected?.id]);

  const selectedComponent = selected?.kind !== "estavelle" ? components.find((c) => c.kind === selected?.kind && c.id === selected?.id) : undefined;

  return <section className="noc-view" data-view={view}>
    <div className="noc-heading">
      <h2>NOC view</h2>
      <div className="actions noc-view-switch" role="group" aria-label="Page focus">
        {(["map", "split", "table"] as const).map((mode) => <button key={mode} type="button" aria-pressed={view === mode} onClick={() => setView(mode)}>{mode === "map" ? "Map" : mode === "table" ? "Table" : "Both"}</button>)}
      </div>
    </div>
    <TutorialHint>A read-only map of this account's physical components (estavelles) and logical ones (exit-node/subnet-router avens, the control plane itself, Bedrock) plotted wherever each has a location — detected, declared, or just authorized but not yet occupied (the hollow markers). Every estavelle, exit-node/subnet-router aven, and declared control-plane/Bedrock location this account has, colored by health where it has one, plus every admin-authorized location -- hollow markers, shown whether or not anything is deployed there yet. A component with no location is listed separately, never guessed onto the map. History, current rate and utilization against capacity are not shown yet -- see docs/admin-console.md.</TutorialHint>
    {resource.error && <Failure message={resource.error} retry={resource.reload} />}
    {locations.error && <Failure message={locations.error} retry={locations.reload} />}
    <div ref={container} className="noc-map" role="application" aria-label="Component map" />
    <ul className="noc-legend">
      {kinds.map((kind) => <li key={kind}><span className="noc-legend-glyph" style={{ color: `var(${kindChartToken[kind]})` }}>{kindGlyph[kind]}</span> {kindLabel[kind]}</li>)}
      <li><span className="noc-legend-glyph" style={{ color: "var(--success)" }}>●</span> OK <span className="noc-legend-glyph" style={{ color: "var(--warning)" }}>▲</span> {warnAtPercent}%+ or stale <span className="noc-legend-glyph" style={{ color: "var(--danger)" }}>■</span> {dangerAtPercent}%+ (CPU, memory)</li>
      <li><span className="noc-legend-glyph" style={{ color: "var(--muted)" }}>○</span> Authorized location</li>
      <li><span className="noc-legend-border" aria-hidden="true" /> National border</li>
      <li><span className="noc-legend-border noc-legend-border-province" aria-hidden="true" /> State/province border</li>
    </ul>
    {components.length > 0 && <div className="table-wrap noc-table"><table className="noc-metrics">
      <caption>
        Metrics over the selected window (min / mean / max)
        <span className="noc-window-switch" role="group" aria-label="Trend window">
          {trendWindows.map((w) => <button key={w.id} type="button" aria-pressed={trendWindow === w.id} onClick={() => setTrendWindow(w.id)}>{w.label}</button>)}
        </span>
      </caption>
      <thead><tr><th>Component</th><th>Status</th><th>CPU</th><th>Memory</th><th>Network rate</th><th>Bytes (cumulative)</th><th>Details</th></tr></thead>
      <tbody>{components.map((component) => {
        const trend = component.trends?.[trendWindow];
        return <tr key={`${component.kind}/${component.id}`}>
          <td>{kindLabel[component.kind] ?? component.kind} — {component.label}</td>
          <td><Status state={componentLevel(component)} label={component.health === "off" ? "Off" : undefined} /></td>
          {/* Bedrock runs inside the control plane: its CPU and memory are the control plane's row, not missing. */}
          {component.kind === "bedrock" ? <td colSpan={2} className="noc-inherited">Runs in the control plane</td> : <>
            <td data-level={loadLevel(component.cpu_percent)}>{trend?.cpu ? formatTrend(trend.cpu, formatPercent) : formatPercent(component.cpu_percent)}</td>
            <td data-level={loadLevel(component.mem_percent)}>{trend?.mem ? formatTrend(trend.mem, formatPercent) : formatPercent(component.mem_percent)}</td>
          </>}
          <td>{formatTrend(trend?.net, formatRate)}</td>
          <td>{component.bytes != null ? formatBytes(component.bytes) : "—"}</td>
          <td>{component.details?.length ? component.details.map((d) => `${d.label}: ${d.value}`).join(" · ") : "—"}</td>
        </tr>;
      })}</tbody>
    </table></div>}
    <details className="noc-location-list">
      <summary>Components with no location ({unplaced.length})</summary>
      {unplaced.length === 0
        ? <p className="lede">Every component has a declared or detected location.</p>
        : <div className="noc-unplaced"><ul>{unplaced.map((component) => <li key={`${component.kind}/${component.id}`}>
          <strong>{kindLabel[component.kind] ?? component.kind}</strong> — {component.label} {component.health && <Status state={healthState(component.health)} label={component.health} />}
        </li>)}</ul></div>}
    </details>

    <Dialog open={Boolean(selected)} title={selected?.kind === "estavelle" ? `Estavelle — ${selected?.estavelle?.location?.label || selected?.estavelle?.region || selected?.id || ""}` : `${kindLabel[selected?.kind ?? ""] ?? selected?.kind} — ${selectedComponent?.label ?? selected?.id ?? ""}`} onClose={() => setSelected(undefined)}>
      {selected?.kind === "estavelle"
        ? (selected.error ? <p role="alert">{selected.error}</p> : !selected.estavelle ? <p>Loading…</p> : <>
          <p><code>{selected.estavelle.address}</code></p>
          <p>Region: {selected.estavelle.region}</p>
          {selected.estavelle.location && <p>Location: {selected.estavelle.location.label || `${selected.estavelle.location.lat}, ${selected.estavelle.location.lon}`} <span className="lede">({selected.estavelle.location_source === "detected" ? "detected via cloud metadata" : "declared"})</span></p>}
          <p>Health: <Status state={estavelleHealthState(selected.estavelle)} label={selected.estavelle.health.admission_state} /></p>
          <p>Sessions: {selected.estavelle.health.sessions ?? "—"}</p>
          <p>Bytes (cumulative): {selected.estavelle.health.bytes != null ? formatBytes(selected.estavelle.health.bytes) : "—"}</p>
          <p>CPU: {formatPercent(selected.estavelle.health.cpu_percent)}</p>
          <p>Memory: {formatPercent(selected.estavelle.health.mem_percent)}</p>
          <p>Last confirmed: <Observed at={selected.estavelle.health.last_confirmed_at} /></p>
        </>)
        : selectedComponent && <>
          <p>Kind: {kindLabel[selectedComponent.kind] ?? selectedComponent.kind}</p>
          {selectedComponent.location && <p>Location: {selectedComponent.location.label || `${selectedComponent.location.lat}, ${selectedComponent.location.lon}`}</p>}
          {selectedComponent.health && <p>Health: <Status state={healthState(selectedComponent.health)} label={selectedComponent.health} /></p>}
          {selectedComponent.bytes != null && <p>Bytes (cumulative): {formatBytes(selectedComponent.bytes)}</p>}
          {selectedComponent.details?.map((d) => <p key={d.label}>{d.label}: {d.value}</p>)}
          {(selectedComponent.cpu_percent != null || selectedComponent.mem_percent != null) && <>
            <p>CPU: {formatPercent(selectedComponent.cpu_percent)}</p>
            <p>Memory: {formatPercent(selectedComponent.mem_percent)}</p>
          </>}
        </>}
      <div className="actions"><button onClick={() => setSelected(undefined)}>Close</button></div>
    </Dialog>
  </section>;
}
