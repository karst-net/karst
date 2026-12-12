// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"testing"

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
