// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraprovision

import "testing"

func TestTLSServerNameForIsDeterministicAndSuffixScoped(t *testing.T) {
	a := TLSServerNameFor("alloc-1", "token-a", "aws.karst.internal")
	b := TLSServerNameFor("alloc-1", "token-a", "aws.karst.internal")
	if a != b {
		t.Fatalf("got %q and %q, want the same input to derive the same label every time", a, b)
	}
	if got := TLSServerNameFor("alloc-1", "token-a", "nomad.karst.internal"); got == a {
		t.Fatalf("got %q for both suffixes, want the suffix to keep the two drivers' labels distinct", got)
	}
	if got := TLSServerNameFor("alloc-1", "token-b", "aws.karst.internal"); got == a {
		t.Fatalf("got %q for both tokens, want a different token to derive a different label", got)
	}
}

// TestTLSServerNameForMatchesTheAWSRustDerivation locks in the exact
// byte-for-byte formula (SHA-256(token), first 6 bytes, lowercase hex)
// bins/karst-scaler-aws's own bundle.rs derives -- both actuators' EC2
// instances are looked up by this same tag value, so a change here that
// silently drifted from the Rust side would break that lookup for every
// AWS-actuated relay, not just newly created ones.
func TestTLSServerNameForMatchesTheAWSRustDerivation(t *testing.T) {
	got := TLSServerNameFor("alloc-xyz", "s3cr3t-token", "aws.karst.internal")
	const want = "alloc-xyz-fb07916a0e7d.aws.karst.internal"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// #777: what an aven's instance reports is final when the registry or AWS
// refused the request itself, and passing when it may work on the next try.
func TestBootFailureIsFinal(t *testing.T) {
	cases := map[string]bool{
		"": false,
		"could not pull ghcr.io/karst-net/karstd:v0.0.0-does-not-exist: manifest unknown":                                                                               true,
		"could not pull ghcr.io/karst-net/karstd:v1: manifest for ghcr.io/karst-net/karstd:v1 not found: manifest unknown: manifest unknown":                            true,
		`could not pull ghcr.io/karst-net/karstd:v1: Head "https://ghcr.io/v2/karst-net/karstd/manifests/v1": denied`:                                                   true,
		"could not pull ghcr.io/karst-net/karstd:v1: unauthorized: authentication required (the GHCR login had failed: unauthorized)":                                   true,
		"could not pull ghcr.io/karst-net/karstd:V1: invalid reference format: repository name (karst-net/karstd) must be lowercase":                                    true,
		"could not read the invitation secret: (AccessDeniedException) when calling the GetSecretValue operation: not authorized":                                       true,
		"could not read the invitation secret: (ResourceNotFoundException) when calling the GetSecretValue operation: Secrets Manager can't find the specified secret.": true,
		"could not pull ghcr.io/karst-net/karstd:v1: toomanyrequests: retry-after: 30s":                                                                                 false,
		`could not pull ghcr.io/karst-net/karstd:v1: Get "https://ghcr.io/v2/": net/http: TLS handshake timeout`:                                                        false,
		`could not pull ghcr.io/karst-net/karstd:v1: Get "https://ghcr.io/v2/": dial tcp: lookup ghcr.io: no such host`:                                                 false,
		"could not pull ghcr.io/karst-net/karstd:v1: received unexpected HTTP status: 503 Service Unavailable":                                                          false,
		"could not read the invitation secret: Could not connect to the endpoint URL: \"https://secretsmanager.us-west-2.amazonaws.com/\"":                              false,
	}
	for reason, want := range cases {
		if got := BootFailureIsFinal(reason); got != want {
			t.Errorf("BootFailureIsFinal(%q) = %v, want %v", reason, got, want)
		}
	}
}
