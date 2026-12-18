package idp

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/okta/okta-sdk-golang/v9/okta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseOktaUser(t *testing.T) {
	type parseOktaUserTest struct {
		name             string
		inputProfile     *okta.User
		expectedUserData *UserData
		assertErrFunc    assert.ErrorAssertionFunc
	}

	parseOktaTestCase1 := parseOktaUserTest{
		name: "Good Request",
		inputProfile: &okta.User{
			Id: okta.PtrString("123"),
			Profile: &okta.UserProfile{
				Email:     okta.PtrString("test@example.com"),
				FirstName: *okta.NewNullableString(okta.PtrString("John")),
				LastName:  *okta.NewNullableString(okta.PtrString("Doe")),
			},
		},
		expectedUserData: &UserData{
			Email: "test@example.com",
			Name:  "John Doe",
			ID:    "123",
			AppMetadata: AppMetadata{
				WTAccountID: "456",
			},
		},
		assertErrFunc: assert.NoError,
	}

	parseOktaTestCase2 := parseOktaUserTest{
		name:             "Invalid okta user",
		inputProfile:     nil,
		expectedUserData: nil,
		assertErrFunc:    assert.Error,
	}

	parseOktaTestCase3 := parseOktaUserTest{
		name:         "User without a profile",
		inputProfile: &okta.User{Id: okta.PtrString("789")},
		expectedUserData: &UserData{
			Email: "",
			Name:  " ",
			ID:    "789",
		},
		assertErrFunc: assert.NoError,
	}

	for _, testCase := range []parseOktaUserTest{parseOktaTestCase1, parseOktaTestCase2, parseOktaTestCase3} {
		t.Run(testCase.name, func(t *testing.T) {
			userData, err := parseOktaUser(testCase.inputProfile)
			testCase.assertErrFunc(t, err, testCase.assertErrFunc)

			if err == nil {
				assert.True(t, userDataEqual(testCase.expectedUserData, userData), "user data should match")
			}
		})

	}
}

// fakeOkta serves the slice of Okta's users API that OktaManager calls and
// records each request it saw, as method plus raw request URI.
type fakeOkta struct {
	t        *testing.T
	mu       sync.Mutex
	requests []string
}

func oktaUserJSON(id, email, first, last string) map[string]any {
	return map[string]any{
		"id":      id,
		"profile": map[string]any{"email": email, "firstName": first, "lastName": last, "login": email},
	}
}

func (f *fakeOkta) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.RequestURI)
	f.mu.Unlock()

	if got := r.Header.Get("Authorization"); got != "SSWS test-token" {
		f.t.Errorf("Authorization = %q, want SSWS test-token", got)
	}

	writeJSON := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(v); err != nil {
			f.t.Errorf("encode: %v", err)
		}
	}

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/users" && r.URL.Query().Get("after") == "":
		// The SDK follows rel="next" by path and query only, so the host
		// here does not matter.
		w.Header().Set("Link", `<https://okta.example.com/api/v1/users?after=u2&limit=200>; rel="next"`)
		writeJSON([]any{
			oktaUserJSON("u1", "one@example.com", "One", "User"),
			oktaUserJSON("u2", "two@example.com", "Two", "User"),
		})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/users" && r.URL.Query().Get("after") == "u2":
		writeJSON([]any{oktaUserJSON("u3", "three@example.com", "Three", "User")})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/users/u1":
		writeJSON(oktaUserJSON("u1", "one@example.com", "One", "User"))
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/users/a+b@example.com":
		writeJSON(oktaUserJSON("u4", "a+b@example.com", "A", "B"))
	case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/users/u1":
		w.WriteHeader(http.StatusNoContent)
	default:
		f.t.Errorf("unexpected request %s %s", r.Method, r.RequestURI)
		http.NotFound(w, r)
	}
}

// newFakeOktaManager returns an OktaManager whose SDK talks to a fakeOkta.
// The SDK keeps only the org URL's host name (it drops any port), so the
// client dials the test server whatever address the SDK asks for.
func newFakeOktaManager(t *testing.T) (*OktaManager, *fakeOkta) {
	t.Helper()

	fake := &fakeOkta{t: t}
	srv := httptest.NewTLSServer(fake)
	t.Cleanup(srv.Close)

	client := srv.Client()
	transport := client.Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	// httptest's certificate is issued for example.com.
	transport.TLSClientConfig.ServerName = "example.com"
	client.Transport = transport

	manager, err := newOktaManager(OktaClientConfig{
		APIToken:      "test-token",
		Issuer:        "https://okta.example.com/oauth2/default",
		TokenEndpoint: "https://okta.example.com/oauth2/default/v1/token",
		GrantType:     "client_credentials",
	}, nil, client)
	require.NoError(t, err)

	return manager, fake
}

func TestOktaManagerAgainstFakeOkta(t *testing.T) {
	ctx := context.Background()
	manager, fake := newFakeOktaManager(t)

	t.Run("GetUserDataByID", func(t *testing.T) {
		user, err := manager.GetUserDataByID(ctx, "u1", AppMetadata{WTAccountID: "acct"})
		require.NoError(t, err)
		assert.Equal(t, "u1", user.ID)
		assert.Equal(t, "one@example.com", user.Email)
		assert.Equal(t, "One User", user.Name)
		assert.Equal(t, "acct", user.AppMetadata.WTAccountID)
	})

	t.Run("GetUserByEmail escapes the email once", func(t *testing.T) {
		users, err := manager.GetUserByEmail(ctx, "a+b@example.com")
		require.NoError(t, err)
		require.Len(t, users, 1)
		assert.Equal(t, "u4", users[0].ID)
		assert.Equal(t, "A B", users[0].Name)
	})

	t.Run("GetAccount follows every page", func(t *testing.T) {
		users, err := manager.GetAccount(ctx, "acct")
		require.NoError(t, err)
		ids := make([]string, 0, len(users))
		for _, user := range users {
			ids = append(ids, user.ID)
			assert.Equal(t, "acct", user.AppMetadata.WTAccountID)
		}
		assert.Equal(t, []string{"u1", "u2", "u3"}, ids)
	})

	t.Run("DeleteUser accepts 204 No Content", func(t *testing.T) {
		require.NoError(t, manager.DeleteUser(ctx, "u1"))
	})

	fake.mu.Lock()
	defer fake.mu.Unlock()
	for _, request := range fake.requests {
		assert.NotContains(t, request, "%25", "a request was escaped twice: %s", request)
	}
	assert.Contains(t, fake.requests, "GET /api/v1/users?limit=200")
	assert.Contains(t, fake.requests, "GET /api/v1/users?after=u2&limit=200")
	assert.Contains(t, fake.requests, "DELETE /api/v1/users/u1")
}

// userDataEqual helper function to compare UserData structs for equality.
func userDataEqual(a, b *UserData) bool {
	if a.Email != b.Email || a.Name != b.Name || a.ID != b.ID {
		return false
	}
	return true
}
