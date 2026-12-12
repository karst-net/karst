// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package metrichistory

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// clockTicksPerSecond is Linux's USER_HZ, fixed at 100 on every platform Go
// targets here (the Rust sampler in crates/karst-procstat makes the same
// call).
const clockTicksPerSecond = 100

// SelfKind and SelfID name the control plane's own series.
const (
	SelfKind = "control_plane"
	SelfID   = "control-plane"
)

// SelfSampler measures this process's own CPU and memory from /proc, so the
// control plane -- which has no peer to report on its behalf -- can show the
// same figures an estavelle or aven does. Linux only; elsewhere it reports
// nothing (nil, never a fabricated 0).
type SelfSampler struct {
	mu        sync.Mutex
	lastTicks float64
	lastAt    time.Time
	cpu, mem  *float64
}

// Latest is the most recent sample; both nil before the first one that had a
// previous point to difference CPU against.
func (s *SelfSampler) Latest() (cpu, mem *float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cpu, s.mem
}

// Sample reads /proc once and updates Latest. CPU needs two samples, so the
// first call returns a nil CPU.
func (s *SelfSampler) Sample(now time.Time) (cpu, mem *float64) {
	stat, errStat := os.ReadFile("/proc/self/stat")
	status, errStatus := os.ReadFile("/proc/self/status")
	meminfo, errInfo := os.ReadFile("/proc/meminfo")

	s.mu.Lock()
	defer s.mu.Unlock()
	s.cpu, s.mem = nil, nil
	if errStat == nil {
		if ticks, ok := parseCPUTicks(stat); ok {
			if !s.lastAt.IsZero() && now.After(s.lastAt) && ticks >= s.lastTicks {
				v := (ticks - s.lastTicks) / clockTicksPerSecond / now.Sub(s.lastAt).Seconds() * 100
				s.cpu = &v
			}
			s.lastTicks, s.lastAt = ticks, now
		}
	}
	if errStatus == nil && errInfo == nil {
		rss, okRSS := kbField(status, "VmRSS:")
		total, okTotal := kbField(meminfo, "MemTotal:")
		if okRSS && okTotal && total > 0 {
			v := rss / total * 100
			s.mem = &v
		}
	}
	return s.cpu, s.mem
}

// Run samples every interval and records each sample under the
// deployment-wide account, until ctx ends.
func (s *SelfSampler) Run(ctx context.Context, store *Store, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	s.Sample(time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			cpu, mem := s.Sample(now)
			if store != nil {
				_ = store.Record(ctx, Observation{AccountID: GlobalAccount, Kind: SelfKind, ID: SelfID, CPU: cpu, Mem: mem})
			}
		}
	}
}

// parseCPUTicks returns utime+stime from a /proc/<pid>/stat line. The command
// name (field 2) may contain spaces and parentheses, so fields are counted
// from the last ')'.
func parseCPUTicks(stat []byte) (float64, bool) {
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(string(stat[end+1:]))
	// After ')' the first field is state (3); utime is field 14, stime 15.
	if len(fields) < 13 {
		return 0, false
	}
	utime, err1 := strconv.ParseFloat(fields[11], 64)
	stime, err2 := strconv.ParseFloat(fields[12], 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return utime + stime, true
}

// kbField reads a "Name:   1234 kB" line.
func kbField(text []byte, name string) (float64, bool) {
	for _, line := range strings.Split(string(text), "\n") {
		if !strings.HasPrefix(line, name) {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, name))
		if len(fields) == 0 {
			return 0, false
		}
		v, err := strconv.ParseFloat(fields[0], 64)
		return v, err == nil
	}
	return 0, false
}
