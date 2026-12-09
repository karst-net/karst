// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package rollout

import (
	"context"

	"github.com/netbirdio/netbird/management/internals/karst/compat"
)

// fleetChecker is compat.FleetChecker under this package's original name --
// kept as an alias, not a redeclaration, so *node.Store (which satisfies
// compat.FleetChecker) keeps satisfying this one with no change at any
// existing call site. ADR-0075 moved the capability-counting mechanism
// itself into package compat so estavellealloc's RequestReplace
// (issue #562) can reuse it without importing rollout.
type fleetChecker = compat.FleetChecker

// ComponentCompatibility is compat.Compatibility under this package's
// original name -- an alias, not a redeclaration, so this package's JSON
// wire shape and every existing caller's type assertions are unchanged.
type ComponentCompatibility = compat.Compatibility

// Preview computes the live, uncached cross-component compatibility answer
// ADR-0066 describes: for each component that declares a required schema,
// count enrolled Karst peers in account whose persisted schema falls below
// it, using compat.Preview (ADR-0075's generalization of the same
// counting-query shape node.Store.CheckEstavelleLifecycle already uses in
// production, control/netmap.go). v1 does not infer a required schema from
// TargetDigest or TargetRelease -- there is no release-to-schema manifest
// anywhere in the release pipeline -- so a component with no Requires*
// field set simply contributes no compatibility rows at all, not a
// "compatible" one either: absence here means "this release introduces no
// new schema requirement control knows about," never a verified fact about
// a fleet that does not yet exist in the code calling this. Called fresh at
// Create, at Start, and on every read -- never cached on the
// Plan/PlanComponent rows -- since fleet state drifts between those calls.
func Preview(ctx context.Context, account string, components []PlanComponent, fleet fleetChecker) ([]ComponentCompatibility, error) {
	requirements := make([]compat.Requirement, 0, len(components)*4)
	for _, component := range components {
		if component.RequiresEstavelleLifecycleSchema != nil {
			requirements = append(requirements, compat.Requirement{Component: component.Name, Capability: compat.CapabilityEstavelleLifecycleSchema, Required: *component.RequiresEstavelleLifecycleSchema})
		}
		if component.RequiresAvenIngressSchema != nil {
			requirements = append(requirements, compat.Requirement{Component: component.Name, Capability: compat.CapabilityAvenIngressSchema, Required: *component.RequiresAvenIngressSchema})
		}
		if component.RequiresDnsZoneAffinitySchema != nil {
			requirements = append(requirements, compat.Requirement{Component: component.Name, Capability: compat.CapabilityDnsZoneAffinitySchema, Required: *component.RequiresDnsZoneAffinitySchema})
		}
		if component.RequiresExitAvailabilitySchema != nil {
			requirements = append(requirements, compat.Requirement{Component: component.Name, Capability: compat.CapabilityExitAvailabilitySchema, Required: *component.RequiresExitAvailabilitySchema})
		}
	}
	return compat.Preview(ctx, account, requirements, fleet)
}

// AnyBlocking is a small helper the API layer uses to turn a Preview result
// into the single boolean Store.Start requires as stillBlocking, so the
// override check cannot silently miss a row a caller forgot to inspect.
func AnyBlocking(compatibility []ComponentCompatibility) bool {
	return compat.AnyBlocking(compatibility)
}
