package webauthn

import (
	"testing"

	"github.com/cplieger/go/core/urlform"
)

// TestRelyingParty_ID pins the accessor a consumer reads to compare a stored
// credential's RPID against the relying party it is running. A wrong value here
// would make a relying-party rename undetectable, which is the one case that
// orphans every registered passkey at once.
func TestRelyingParty_ID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		id   string
	}{
		{name: "domain", id: "example.com"},
		{name: "subdomain", id: "auth.example.com"},
		{name: "localhost", id: "localhost"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rp, err := New(RPConfig{ID: tt.id, DisplayName: "Example", Origins: []string{"https://" + tt.id}})
			if err != nil {
				t.Fatalf("New(RPConfig{ID: %q}): %v", tt.id, err)
			}
			if got := rp.ID(); got != tt.id {
				t.Errorf("RelyingParty.ID() = %q, want %q", got, tt.id)
			}
		})
	}
}

// exampleOrigin is the origin every ceremony test begins at: the relying
// party's own https origin, which both arms of CheckOrigin admit.
func exampleOrigin(t *testing.T) urlform.Origin {
	t.Helper()
	return mustParseOrigin(t, "https://example.com")
}

func mustParseOrigin(t testing.TB, raw string) urlform.Origin {
	t.Helper()
	o, err := urlform.ParseOrigin(raw)
	if err != nil {
		t.Fatalf("urlform.ParseOrigin(%q): %v", raw, err)
	}
	return o
}
