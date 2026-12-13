// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"testing"

	"github.com/netbirdio/netbird/management/internals/karst/bedrock"
	"github.com/netbirdio/netbird/management/internals/karst/metrichistory"
)

func stat(min, max, mean float64, n int) *metrichistory.Stat {
	return &metrichistory.Stat{Min: min, Max: max, Mean: mean, N: n}
}

func TestMergeTrendsTakesWorstCaseCPUAndSumsNetwork(t *testing.T) {
	a := map[string]metrichistory.Trend{"5m": {CPU: stat(10, 40, 20, 5), Mem: stat(1, 2, 1.5, 5), Net: stat(100, 300, 200, 4)}}
	b := map[string]metrichistory.Trend{"5m": {CPU: stat(30, 35, 32, 6), Net: stat(50, 60, 55, 3)}, "1d": {CPU: stat(1, 2, 1, 9)}}

	got := mergeTrends([]map[string]metrichistory.Trend{a, b})

	cpu := got["5m"].CPU
	if cpu.Min != 30 || cpu.Max != 40 || cpu.Mean != 32 || cpu.N != 6 {
		t.Fatalf("cpu must be the element-wise maximum (a group's worst gateway): %+v", cpu)
	}
	if mem := got["5m"].Mem; mem == nil || mem.Max != 2 {
		t.Fatalf("a metric only one route has must survive the merge: %+v", mem)
	}
	if net := got["5m"].Net; net.Min != 150 || net.Max != 360 || net.Mean != 255 {
		t.Fatalf("network rate is additive across routes: %+v", net)
	}
	if got["1d"].CPU == nil {
		t.Fatal("a window only one route has must survive the merge")
	}
}

func TestMergeTrendsOfNothingIsNil(t *testing.T) {
	if got := mergeTrends(nil); got != nil {
		t.Fatalf("got %+v, want nil so the field is omitted", got)
	}
}

func TestBedrockNocFacts(t *testing.T) {
	two := [][]byte{{1}, {2}}
	state := func(q uint32, authorities [][]byte) *bedrock.State {
		return &bedrock.State{Q: q, Authorities: authorities, HeadSeq: 7, Covered: map[string]bedrock.NodeCoverage{"a": {}}}
	}
	cases := []struct {
		name       string
		cfg        bedrock.Configuration
		state      *bedrock.State
		uncovered  []string
		wantHealth string
		wantAlert  string
	}{
		{"off reports off, never unknown", bedrock.Configuration{Mode: bedrock.ModeOff}, nil, nil, "off", ""},
		{"unset mode is off", bedrock.Configuration{}, nil, nil, "off", ""},
		{"off never alerts, even with devices enforcing would cut off", bedrock.Configuration{Mode: bedrock.ModeOff}, state(3, two), []string{"x"}, "off", ""},
		{"on but no ledger is a warning", bedrock.Configuration{Mode: bedrock.ModeAdvisory}, nil, nil, "confirmed", "warning"},
		{"healthy", bedrock.Configuration{Mode: bedrock.ModeEnforcing}, state(2, two), nil, "confirmed", ""},
		{"fewer authorities than the quorum", bedrock.Configuration{Mode: bedrock.ModeEnforcing}, state(3, two), nil, "confirmed", "warning"},
		{"uncovered devices while advisory", bedrock.Configuration{Mode: bedrock.ModeAdvisory}, state(2, two), []string{"x"}, "confirmed", "warning"},
		{"uncovered devices while enforcing would be cut off", bedrock.Configuration{Mode: bedrock.ModeEnforcing}, state(2, two), []string{"x"}, "confirmed", "critical"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			health, alert, details := bedrockNocFacts(&cfg, tc.state, tc.uncovered)
			if health != tc.wantHealth || alert != tc.wantAlert {
				t.Fatalf("health=%q alert=%q, want %q/%q", health, alert, tc.wantHealth, tc.wantAlert)
			}
			if len(details) == 0 || details[0].Label != "Mode" || details[0].Value == "" {
				t.Fatalf("details must always lead with the mode: %+v", details)
			}
			if last := details[len(details)-1]; last.Label != "Uncovered devices" {
				t.Fatalf("details must always report coverage, whatever the mode: %+v", details)
			}
		})
	}
}
