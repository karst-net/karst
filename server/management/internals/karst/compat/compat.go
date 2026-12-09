// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package compat generalizes the one-directional, capability-specific
// fleet-compatibility check ADR-0066 introduced for rollout plans
// (rollout.Preview) into a shape any caller choosing a component version
// can reuse before acting on that choice (ADR-0075, issue #562): does the
// fleet currently enrolled in an account already satisfy a given schema
// requirement, or would choosing this version strand agents that have not
// reported it yet.
//
// This is deliberately distinct from node.ControlCheck (control/netmap.go),
// which is a synchronous, per-request, node-reports-to-control diagnostic
// recorded against a hardcoded constant the currently-running control
// binary enforces. Preview below answers a different question in the
// opposite direction: for an admin-chosen target requirement that may not
// yet be, and may never become, anything control itself enforces, how many
// already-enrolled peers would fall short of it.
package compat

import (
	"context"
	"fmt"

	"gorm.io/gorm"
)

// Capability names mirror node.Store's four schema columns
// (node/capabilities.go's Set*Schema/Count*Below pairs). Duplicated here
// rather than imported from node, the same no-cross-import convention
// rollout.fleetChecker already used before this package existed: a schema
// name is a stable string either way, and importing node directly here
// would give this package a dependency a rollout plan or an estavelle
// replacement request has no other reason to carry.
const (
	CapabilityEstavelleLifecycleSchema = "estavelle_lifecycle_schema"
	CapabilityAvenIngressSchema        = "aven_ingress_schema"
	CapabilityDnsZoneAffinitySchema    = "dns_zone_affinity_schema"
	CapabilityExitAvailabilitySchema   = "exit_availability_schema"
)

// Requirement is one caller-declared "this chosen version needs fleet
// capability X at schema >= N" fact. Component is a caller-chosen label
// for the result row and message only (a rollout component name, an
// estavelle allocation ID, ...) -- it has no meaning inside this package.
type Requirement struct {
	Component  string
	Capability string
	Required   uint32
}

// Compatibility is one Requirement's fleet-wide answer. Blocking is the
// authoritative signal; IncompatiblePeerCount and Message both exist only
// to explain it.
type Compatibility struct {
	Component             string `json:"component"`
	Capability            string `json:"capability"`
	Required              uint32 `json:"required"`
	IncompatiblePeerCount int64  `json:"incompatible_peer_count"`
	Blocking              bool   `json:"blocking"`
	Message               string `json:"message,omitempty"`
}

// FleetChecker is node.Store's own four CountXBelow methods, accepted
// structurally so this package never imports node directly. *node.Store
// already implements all four (node/capabilities.go:64,70,92,114).
type FleetChecker interface {
	CountEstavelleLifecycleBelow(ctx context.Context, account string, required uint32, tx *gorm.DB) (int64, error)
	CountAvenIngressBelow(ctx context.Context, account string, required uint32, tx *gorm.DB) (int64, error)
	CountDnsZoneAffinityBelow(ctx context.Context, account string, required uint32, tx *gorm.DB) (int64, error)
	CountExitAvailabilityBelow(ctx context.Context, account string, required uint32, tx *gorm.DB) (int64, error)
}

// Preview computes the live, uncached answer for every requirement: how
// many enrolled Karst peers in account fall below the required schema for
// that requirement's capability, using the same counting-query shape
// node.Store.countCapabilityBelow already uses in production. A
// Requirement with Required == 0 is the caller's business to omit --
// Preview treats every Requirement passed to it as declared, there is no
// "0 means no requirement" special case here (callers such as rollout.Preview
// decide that before building the []Requirement slice).
func Preview(ctx context.Context, account string, requirements []Requirement, fleet FleetChecker) ([]Compatibility, error) {
	if fleet == nil {
		return nil, fmt.Errorf("compat: fleet compatibility checker is not configured")
	}
	results := make([]Compatibility, 0, len(requirements))
	for _, requirement := range requirements {
		count, err := countFor(ctx, fleet, requirement.Capability, account, requirement.Required)
		if err != nil {
			return nil, err
		}
		result := Compatibility{
			Component:             requirement.Component,
			Capability:            requirement.Capability,
			Required:              requirement.Required,
			IncompatiblePeerCount: count,
			Blocking:              count > 0,
		}
		if result.Blocking {
			result.Message = fmt.Sprintf("%d enrolled Karst agents have not reported %s %d; upgrade them and refresh their netmaps, or remove retired agents, before proceeding with %s", count, requirement.Capability, requirement.Required, requirement.Component)
		}
		results = append(results, result)
	}
	return results, nil
}

func countFor(ctx context.Context, fleet FleetChecker, capability, account string, required uint32) (int64, error) {
	switch capability {
	case CapabilityEstavelleLifecycleSchema:
		return fleet.CountEstavelleLifecycleBelow(ctx, account, required, nil)
	case CapabilityAvenIngressSchema:
		return fleet.CountAvenIngressBelow(ctx, account, required, nil)
	case CapabilityDnsZoneAffinitySchema:
		return fleet.CountDnsZoneAffinityBelow(ctx, account, required, nil)
	case CapabilityExitAvailabilitySchema:
		return fleet.CountExitAvailabilityBelow(ctx, account, required, nil)
	default:
		return 0, fmt.Errorf("compat: unknown capability %q", capability)
	}
}

// AnyBlocking is a small helper a caller uses to turn a Preview result into
// a single boolean, so it cannot silently miss a row it forgot to inspect.
func AnyBlocking(results []Compatibility) bool {
	for _, result := range results {
		if result.Blocking {
			return true
		}
	}
	return false
}
