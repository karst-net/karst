// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadEnrollmentRelayCA(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "estavelle.crt")
	if err := os.WriteFile(cert, []byte("\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	junk := filepath.Join(dir, "junk")
	if err := os.WriteFile(junk, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ path, want string }{
		"unset":           {"", ""},
		"missing file":    {filepath.Join(dir, "absent"), ""},
		"not PEM":         {junk, ""},
		"PEM, normalized": {cert, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := loadEnrollmentRelayCA(tc.path); got != tc.want {
				t.Fatalf("loadEnrollmentRelayCA(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}
