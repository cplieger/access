package account

import (
	"bytes"
	"strconv"
	"testing"
	"time"

	"github.com/cplieger/go/core/masked"
)

// TestShownSecretsHaveABound: a full table refuses nobody and forgets nobody.
func TestShownSecretsHaveABound(t *testing.T) {
	t.Parallel()
	now := time.Now()
	s := newShownSecrets()
	first, kept := s.begin(enrollee{user: 1}, 0, masked.Secret{}, now.Add(time.Minute))
	for i := 2; i <= maxShown; i++ {
		s.begin(enrollee{setup: strconv.Itoa(i)}, 0, masked.Secret{}, now)
	}
	secret, name := s.begin(enrollee{user: -1}, 0, masked.Secret{}, now)
	if len(secret) == 0 || !name.IsZero() {
		t.Errorf("a begin at a full table: a secret of %d bytes, remembered %t; want one that is not remembered", len(secret), !name.IsZero())
	}
	if again, name := s.begin(enrollee{user: 1}, 0, kept, now); !bytes.Equal(again, first) || !name.IsZero() {
		t.Error("the full table forgot somebody")
	}
	// The others have run out, so there is room again.
	if _, name = s.begin(enrollee{user: -1}, 0, masked.Secret{}, now.Add(ticketLifetime)); name.IsZero() || len(s.byName) != 2 || len(s.byOwner) != 2 {
		t.Errorf("after ten minutes: remembered %t, %d and %d entries; want room, and the two that live", !name.IsZero(), len(s.byName), len(s.byOwner))
	}
}
