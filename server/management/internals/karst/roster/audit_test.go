// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package roster

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeMapper struct{ err error }

func (f fakeMapper) MappingVersions(_ context.Context, accounts []string) (map[string]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]string{}
	for _, account := range accounts {
		out[account] = "version-of-" + account
	}
	return out, nil
}

func TestAuditReferencesArePublishedButNeverWithholdTheRoster(t *testing.T) {
	entries := []Entry{entry("a", key(1), "t1")}
	path := filepath.Join(t.TempDir(), "roster.toml")
	write := func(mapper AuditMapper) string {
		t.Helper()
		refresher, err := New(fixed{rows: entries}, Config{Path: path, Audit: mapper}, func(string, ...any) {})
		require.NoError(t, err)
		require.NoError(t, refresher.Once())
		contents, err := os.ReadFile(path)
		require.NoError(t, err)
		return string(contents)
	}
	with := write(fakeMapper{})
	require.Contains(t, with, `audit_mapping = "version-of-t1"`)
	require.NotContains(t, with, "usage_mapping", "that field can cut traffic on a relay enforcing spending caps")

	plain := string(Render(entries, ""))
	require.Equal(t, plain, write(nil))
	require.Equal(t, plain, write(fakeMapper{err: errors.New("database is down")}))
}
