// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package karstmcp

import (
	"context"
	"net/url"
	"strconv"
	"sync"

	api "github.com/netbirdio/netbird/shared/management/http/api"
	karstapi "github.com/netbirdio/netbird/shared/management/http/api/karst"
)

type versionsResp struct {
	Control struct {
		Version  string `json:"version"`
		Revision string `json:"revision"`
	} `json:"control"`
	DeploymentStatus string `json:"deployment_status"`
}

type deviceCounts struct {
	Total   int `json:"total"`
	Online  int `json:"online"`
	Offline int `json:"offline"`
}

type alertRef struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Label string `json:"label"`
	Alert string `json:"alert"`
}

type summaryOut struct {
	ObservedAt      string            `json:"observed_at"`
	ControlVersion  string            `json:"control_version,omitempty"`
	ControlRevision string            `json:"control_revision,omitempty"`
	Devices         *deviceCounts     `json:"devices,omitempty"`
	RelaysByState   map[string]int    `json:"relays_by_admission_state,omitempty"`
	AvensByState    map[string]int    `json:"avens_by_state,omitempty"`
	Alerts          []alertRef        `json:"alerts,omitempty" jsonschema:"components with a warning or critical alert"`
	Unreadable      map[string]string `json:"unreadable,omitempty" jsonschema:"sections the credential could not read, with why"`
}

// Aven is an exit or subnet router node that Karst launched.
type Aven struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	State             string   `json:"state"`
	Location          string   `json:"location,omitempty"`
	InfraConnectionID string   `json:"infra_connection_id,omitempty"`
	Subnets           []string `json:"subnets"`
	ExitV4            bool     `json:"exit_v4"`
	ExitV6            bool     `json:"exit_v6"`
	PermittedGroups   []string `json:"permitted_groups"`
	DeviceID          string   `json:"device_id,omitempty"`
	FailedStep        string   `json:"failed_step,omitempty"`
	FailureReason     string   `json:"failure_reason,omitempty"`
	ReplacementState  string   `json:"replacement_state,omitempty"`
	Image             string   `json:"image,omitempty"`
	CreatedAt         string   `json:"created_at,omitempty"`
	UpdatedAt         string   `json:"updated_at,omitempty"`
}

type listAvensIn struct {
	State  string `json:"state,omitempty" jsonschema:"only Avens in this state, e.g. running or failed"`
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty" jsonschema:"page size, 1 to 100 (default 50)"`
}

type listAvensOut struct {
	ObservedAt string `json:"observed_at"`
	Matching   int    `json:"matching"`
	Avens      []Aven `json:"avens"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// Relay is an Estavelle relay that devices can reach each other through.
type Relay struct {
	ID              string  `json:"id"`
	Region          string  `json:"region"`
	Address         string  `json:"address"`
	Location        string  `json:"location,omitempty"`
	Retiring        bool    `json:"retiring"`
	AdmissionState  string  `json:"admission_state" jsonschema:"confirmed, stale or unknown"`
	LastConfirmedAt string  `json:"last_confirmed_at,omitempty"`
	Sessions        *int    `json:"sessions,omitempty"`
	CPUPercent      float32 `json:"cpu_percent,omitempty"`
	MemPercent      float32 `json:"mem_percent,omitempty"`
}

// RelayAllocation is a relay that Karst launched in the account's own cloud.
type RelayAllocation struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	State             string   `json:"state"`
	Location          string   `json:"location"`
	InfraConnectionID string   `json:"infra_connection_id"`
	RelayID           string   `json:"relay_id,omitempty"`
	PermittedGroups   []string `json:"permitted_groups"`
	FailedStep        string   `json:"failed_step,omitempty"`
	FailureReason     string   `json:"failure_reason,omitempty"`
	ReplacementState  string   `json:"replacement_state,omitempty"`
	CreatedAt         string   `json:"created_at,omitempty"`
}

type listRelaysOut struct {
	ObservedAt            string            `json:"observed_at"`
	Relays                []Relay           `json:"relays"`
	Allocations           []RelayAllocation `json:"allocations"`
	AllocationsUnreadable string            `json:"allocations_unreadable,omitempty"`
}

// Component is one item on the operations view: a relay, route, Bedrock node or the control plane.
type Component struct {
	ID       string            `json:"id"`
	Kind     string            `json:"kind"`
	Label    string            `json:"label"`
	Health   string            `json:"health,omitempty"`
	Alert    string            `json:"alert,omitempty"`
	Location string            `json:"location,omitempty"`
	Details  map[string]string `json:"details,omitempty"`
}

type listComponentsIn struct {
	Kind       string `json:"kind,omitempty" jsonschema:"bedrock, control_plane, estavelle or route"`
	AlertsOnly bool   `json:"alerts_only,omitempty"`
	Cursor     string `json:"cursor,omitempty"`
	Limit      int    `json:"limit,omitempty" jsonschema:"page size, 1 to 100 (default 50)"`
}

type listComponentsOut struct {
	ObservedAt string      `json:"observed_at"`
	Matching   int         `json:"matching"`
	Components []Component `json:"components"`
	NextCursor string      `json:"next_cursor,omitempty"`
}

// InfraConnection is a cloud or cluster account Karst can launch Avens and relays into.
// Launch settings (roles, networks, keys) are left out on purpose.
type InfraConnection struct {
	ID                 string `json:"id"`
	Type               string `json:"type"`
	Mode               string `json:"mode"`
	Label              string `json:"label,omitempty"`
	Location           string `json:"location,omitempty"`
	Status             string `json:"status,omitempty"`
	LastValidatedAt    string `json:"last_validated_at,omitempty"`
	LastError          string `json:"last_error,omitempty"`
	SupportsAllocation bool   `json:"supports_allocation"`
	CreatedAt          string `json:"created_at,omitempty"`
}

type listInfraOut struct {
	ObservedAt  string            `json:"observed_at"`
	Connections []InfraConnection `json:"connections"`
}

type auditIn struct {
	Actor  string `json:"actor,omitempty" jsonschema:"only entries by this actor"`
	Action string `json:"action,omitempty" jsonschema:"only entries with this action"`
	Cursor string `json:"cursor,omitempty" jsonschema:"next_cursor from an earlier call"`
	Limit  int    `json:"limit,omitempty" jsonschema:"page size, 1 to 100 (default 50)"`
}

// AuditEntry is one entry of the account's tamper-evident audit log.
type AuditEntry struct {
	Sequence  int    `json:"sequence"`
	CreatedAt string `json:"created_at"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Detail    string `json:"detail,omitempty"`
}

type auditOut struct {
	ObservedAt        string       `json:"observed_at"`
	Entries           []AuditEntry `json:"entries"`
	NextCursor        string       `json:"next_cursor,omitempty"`
	ContradictsAnchor bool         `json:"contradicts_anchor" jsonschema:"the log no longer matches its last anchor"`
}

func init() {
	define("karst_network_summary", "Summarise the network",
		"Get a one-call overview: device counts, relay and Aven states, components with alerts and the control-plane version. "+
			"Sections the credential cannot read are listed under unreadable.",
		func(struct{}) map[string]string { return nil },
		func(ctx context.Context, env *toolEnv, cred credential, _ struct{}) (summaryOut, error) {
			out := summaryOut{ObservedAt: ts(env.now())}
			var (
				mu   sync.Mutex
				wg   sync.WaitGroup
				errs = map[string]error{}
			)
			run := func(section string, f func() error) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := f(); err != nil {
						mu.Lock()
						errs[section] = err
						mu.Unlock()
					}
				}()
			}
			var (
				peers  []api.PeerBatch
				relays []karstapi.Estavelle
				avens  []karstapi.AvenAllocation
				comps  []karstapi.NocComponent
				vers   versionsResp
			)
			run("devices", func() error { return env.client.get(ctx, cred, epPeers, nil, nil, &peers) })
			run("relays", func() error { return env.client.get(ctx, cred, epKarstEstavelles, nil, nil, &relays) })
			run("avens", func() error { return env.client.get(ctx, cred, epKarstAvenAllocs, nil, nil, &avens) })
			run("alerts", func() error { return env.client.get(ctx, cred, epKarstComponents, nil, nil, &comps) })
			run("version", func() error { return env.client.get(ctx, cred, epKarstVersions, nil, nil, &vers) })
			wg.Wait()

			if len(errs) == 5 {
				// Nothing was readable: report the first cause rather than an empty summary.
				for _, s := range []string{"devices", "relays", "avens", "alerts", "version"} {
					return out, errs[s]
				}
			}
			if len(errs) > 0 {
				out.Unreadable = map[string]string{}
				for s, err := range errs {
					out.Unreadable[s] = err.Error()
				}
			}
			if errs["devices"] == nil {
				c := deviceCounts{Total: len(peers)}
				for _, p := range peers {
					if p.Connected {
						c.Online++
					} else {
						c.Offline++
					}
				}
				out.Devices = &c
			}
			if errs["relays"] == nil {
				out.RelaysByState = map[string]int{}
				for _, r := range relays {
					out.RelaysByState[string(r.Health.AdmissionState)]++
				}
			}
			if errs["avens"] == nil {
				out.AvensByState = map[string]int{}
				for _, a := range avens {
					s := enum(a.State)
					if s == "" {
						s = "unknown"
					}
					out.AvensByState[s]++
				}
			}
			if errs["alerts"] == nil {
				out.Alerts = []alertRef{}
				for _, c := range comps {
					if c.Alert != nil {
						out.Alerts = append(out.Alerts, alertRef{ID: c.Id, Kind: string(c.Kind), Label: scrubText(c.Label), Alert: string(*c.Alert)})
					}
				}
			}
			if errs["version"] == nil {
				out.ControlVersion, out.ControlRevision = vers.Control.Version, vers.Control.Revision
			}
			return out, nil
		})

	define("karst_list_avens", "List Avens",
		"List the Avens (exit and subnet router nodes) Karst launched, with their state and any failure.",
		func(in listAvensIn) map[string]string { return nil },
		func(ctx context.Context, env *toolEnv, cred credential, in listAvensIn) (listAvensOut, error) {
			if err := validFilter("state", in.State, 64); err != nil {
				return listAvensOut{}, err
			}
			var allocs []karstapi.AvenAllocation
			if err := env.client.get(ctx, cred, epKarstAvenAllocs, nil, nil, &allocs); err != nil {
				return listAvensOut{}, err
			}
			matching := make([]Aven, 0, len(allocs))
			for _, a := range allocs {
				state := enum(a.State)
				if in.State != "" && state != in.State {
					continue
				}
				matching = append(matching, Aven{
					ID: str(a.Id), Name: scrubPtr(a.Name), State: state, Location: str(a.Location), InfraConnectionID: str(a.InfraConnectionId),
					Subnets: strs(a.Subnets), ExitV4: boolp(a.ExitV4), ExitV6: boolp(a.ExitV6), PermittedGroups: strs(a.PermittedGroups),
					DeviceID: str(a.PeerId), FailedStep: enum(a.FailedStep), FailureReason: scrubPtr(a.FailureReason),
					ReplacementState: enum(a.ReplacementState), Image: str(a.Image), CreatedAt: tsp(a.CreatedAt), UpdatedAt: tsp(a.UpdatedAt),
				})
			}
			page, next, err := pageOf(matching, in.Cursor, in.Limit)
			if err != nil {
				return listAvensOut{}, err
			}
			return listAvensOut{ObservedAt: ts(env.now()), Matching: len(matching), Avens: page, NextCursor: next}, nil
		})

	define("karst_list_relays", "List relays",
		"List the Estavelle relays available to the account with their health, and the relays Karst launched in the account's own cloud.",
		func(struct{}) map[string]string { return nil },
		func(ctx context.Context, env *toolEnv, cred credential, _ struct{}) (listRelaysOut, error) {
			var relays []karstapi.Estavelle
			if err := env.client.get(ctx, cred, epKarstEstavelles, nil, nil, &relays); err != nil {
				return listRelaysOut{}, err
			}
			out := listRelaysOut{ObservedAt: ts(env.now()), Relays: make([]Relay, 0, len(relays)), Allocations: []RelayAllocation{}}
			for _, r := range relays {
				rel := Relay{
					ID: str(r.Id), Region: r.Region, Address: r.Address, Retiring: boolp(r.Retiring),
					AdmissionState: string(r.Health.AdmissionState), LastConfirmedAt: tsp(r.Health.LastConfirmedAt), Sessions: r.Health.Sessions,
				}
				if r.Location != nil {
					rel.Location = scrubPtr(r.Location.Label)
				}
				if r.Health.CpuPercent != nil {
					rel.CPUPercent = *r.Health.CpuPercent
				}
				if r.Health.MemPercent != nil {
					rel.MemPercent = *r.Health.MemPercent
				}
				out.Relays = append(out.Relays, rel)
			}
			var allocs []karstapi.EstavelleAllocation
			if err := env.client.get(ctx, cred, epKarstEstAllocs, nil, nil, &allocs); err != nil {
				out.AllocationsUnreadable = err.Error()
				return out, nil
			}
			for _, a := range allocs {
				out.Allocations = append(out.Allocations, RelayAllocation{
					ID: str(a.Id), Name: scrubText(a.Name), State: enum(a.State), Location: a.Location, InfraConnectionID: a.InfraConnectionId,
					RelayID: str(a.EstavelleId), PermittedGroups: append([]string{}, a.PermittedGroups...), FailedStep: enum(a.FailedStep),
					FailureReason: scrubPtr(a.FailureReason), ReplacementState: enum(a.ReplacementState), CreatedAt: tsp(a.CreatedAt),
				})
			}
			return out, nil
		})

	define("karst_list_components", "List operations components",
		"List the components on the operations view (relays, routes, Bedrock nodes, control plane) with health and alerts.",
		func(in listComponentsIn) map[string]string { return nil },
		func(ctx context.Context, env *toolEnv, cred credential, in listComponentsIn) (listComponentsOut, error) {
			if in.Kind != "" {
				if err := oneOf("kind", in.Kind, "bedrock", "control_plane", "estavelle", "route"); err != nil {
					return listComponentsOut{}, err
				}
			}
			var comps []karstapi.NocComponent
			if err := env.client.get(ctx, cred, epKarstComponents, nil, nil, &comps); err != nil {
				return listComponentsOut{}, err
			}
			matching := make([]Component, 0, len(comps))
			for _, c := range comps {
				if in.Kind != "" && string(c.Kind) != in.Kind {
					continue
				}
				if in.AlertsOnly && c.Alert == nil {
					continue
				}
				comp := Component{ID: c.Id, Kind: string(c.Kind), Label: scrubText(c.Label), Health: enum(c.Health), Alert: enum(c.Alert)}
				if c.Location != nil {
					comp.Location = scrubPtr(c.Location.Label)
				}
				if c.Details != nil && len(*c.Details) > 0 {
					comp.Details = map[string]string{}
					for _, d := range *c.Details {
						comp.Details[scrubText(d.Label)] = scrubText(d.Value)
					}
				}
				matching = append(matching, comp)
			}
			page, next, err := pageOf(matching, in.Cursor, in.Limit)
			if err != nil {
				return listComponentsOut{}, err
			}
			return listComponentsOut{ObservedAt: ts(env.now()), Matching: len(matching), Components: page, NextCursor: next}, nil
		})

	define("karst_list_infrastructure_connections", "List infrastructure connections",
		"List the cloud and cluster accounts Karst can launch Avens and relays into, with their validation status. "+
			"Launch settings such as roles, networks and keys are not returned.",
		func(struct{}) map[string]string { return nil },
		func(ctx context.Context, env *toolEnv, cred credential, _ struct{}) (listInfraOut, error) {
			var conns []karstapi.InfrastructureConnection
			if err := env.client.get(ctx, cred, epKarstInfraConns, nil, nil, &conns); err != nil {
				return listInfraOut{}, err
			}
			out := listInfraOut{ObservedAt: ts(env.now()), Connections: make([]InfraConnection, 0, len(conns))}
			for _, c := range conns {
				out.Connections = append(out.Connections, InfraConnection{
					ID: str(c.Id), Type: string(c.Type), Mode: string(c.Mode), Label: scrubPtr(c.Label), Location: scrubPtr(c.LocationLabel),
					Status: enum(c.Status), LastValidatedAt: tsp(c.LastValidatedAt), LastError: scrubPtr(c.LastError),
					SupportsAllocation: c.SupportsAllocation, CreatedAt: tsp(c.CreatedAt),
				})
			}
			return out, nil
		})

	define("karst_list_audit_events", "List audit log entries",
		"List the account's audit log, newest first, optionally by actor or action. Needs a credential whose role may read the audit log.",
		func(in auditIn) map[string]string {
			return map[string]string{"actor": truncate(in.Actor, 64), "action": truncate(in.Action, 64)}
		},
		func(ctx context.Context, env *toolEnv, cred credential, in auditIn) (auditOut, error) {
			if err := firstErr(validFilter("actor", in.Actor, 256), validFilter("action", in.Action, 128), validFilter("cursor", in.Cursor, 512)); err != nil {
				return auditOut{}, err
			}
			limit, err := clampLimit(in.Limit)
			if err != nil {
				return auditOut{}, err
			}
			q := url.Values{}
			setIf(q, "actor", in.Actor)
			setIf(q, "action", in.Action)
			setIf(q, "cursor", in.Cursor)
			q.Set("limit", strconv.Itoa(limit))
			var page karstapi.AuditPage
			if err := env.client.get(ctx, cred, epKarstAuditEvents, nil, q, &page); err != nil {
				return auditOut{}, err
			}
			out := auditOut{ObservedAt: ts(env.now()), Entries: make([]AuditEntry, 0, len(page.Items)), NextCursor: str(page.NextCursor), ContradictsAnchor: page.Anchor.ContradictsAnchor}
			for _, e := range page.Items {
				out.Entries = append(out.Entries, AuditEntry{
					Sequence: e.Sequence, CreatedAt: ts(e.CreatedAt), Actor: scrubText(e.Actor), Action: e.Action,
					Target: scrubText(e.Target), Detail: scrubPtr(e.Detail),
				})
			}
			return out, nil
		})
}
