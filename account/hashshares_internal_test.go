package account

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
)

// reserveCount is a hashing that counts its reservations and answers a
// permit that does nothing.
type reserveCount struct{ protected, anonymous atomic.Int64 }

func (r *reserveCount) Reserve(context.Context) (hashPermit, error) {
	r.protected.Add(1)
	return nopPermit{}, nil
}

func (r *reserveCount) ReserveAnonymous(context.Context) (hashPermit, error) {
	r.anonymous.Add(1)
	return nopPermit{}, nil
}

type nopPermit struct{}

func (nopPermit) Verify(string, access.Hash) (ok, needsRehash bool, err error) {
	return false, false, nil
}
func (nopPermit) Hash(string) (access.Hash, error) { return access.Hash{}, nil }
func (nopPermit) Release()                         {}

// TestBackedRefusesAbsentBacking pins DESIGN-v3 section 6 step 1 point 5's
// protected share: it is reached only with a check's success. No backing,
// and each check's zero result, is errUnbacked with nothing reserved; each
// success reserves one protected permit.
func TestBackedRefusesAbsentBacking(t *testing.T) {
	t.Parallel()
	absent := []struct {
		b    backing
		name string
	}{
		{name: "none"},
		{name: "session", b: liveSession{}},
		{name: "operator", b: operator{}},
		{name: "known_browser", b: knownDevice{}},
		{name: "unverified_password", b: &passwordAttempt{}},
		{name: "unverified_proof", b: &proven{}},
		{name: "tokenless_draft", b: &draftOf{via: ViaSetup}},
		{name: "draft_ticket", b: &ticket{next: NextEnrol, draft: &draftOf{token: access.NewHash("invite")}}},
		{name: "no_ticket", b: &ticket{}},
		{name: "unnamed_link", b: &pendingLink{}},
	}
	for _, tc := range absent {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &reserveCount{}
			if _, err := (hashShares{h: r}).backed(t.Context(), tc.b); !errors.Is(err, errUnbacked) {
				t.Errorf("backed = %v, want errUnbacked", err)
			}
			if n := r.protected.Load() + r.anonymous.Load(); n != 0 {
				t.Errorf("reservations = %d, want 0", n)
			}
		})
	}
	present := []struct {
		b    backing
		name string
	}{
		{name: "session", b: liveSession{id: "s1"}},
		{name: "operator", b: operator{outOfBand: true}},
		{name: "known_browser", b: knownDevice{user: &access.User{ID: 1}}},
		{name: "verified_password", b: &passwordAttempt{verified: access.NewHash("stored")}},
		{name: "code_proof", b: &proven{check: &codeCheck{}}},
		{name: "token_draft", b: &draftOf{token: access.NewHash("invite"), via: ViaInvite}},
		{name: "user_ticket", b: &ticket{next: NextSecondFactor}},
		{name: "named_link", b: &pendingLink{Subject: "sub"}},
	}
	for _, tc := range present {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &reserveCount{}
			if _, err := (hashShares{h: r}).backed(t.Context(), tc.b); err != nil {
				t.Errorf("backed = %v, want a permit", err)
			}
			if n, anon := r.protected.Load(), r.anonymous.Load(); n != 1 || anon != 0 {
				t.Errorf("protected, anonymous reservations = %d, %d; want 1, 0", n, anon)
			}
		})
	}
}

// TestDraftReservesByItsToken: a creation no checked token started, a
// registration or a tokenless setup, hashes in the anonymous share; one an
// invite or a setup token started, in the protected share; a later step of
// an existing user's ticket, in the protected share.
func TestDraftReservesByItsToken(t *testing.T) {
	t.Parallel()
	token := access.NewHash("token")
	cases := []struct {
		entry     pending
		name      string
		protected bool
	}{
		{name: "registration", entry: pending{ticket: ticket{next: NextEnrol, draft: &draftOf{via: ViaRegistration}}}},
		{name: "tokenless_setup", entry: pending{ticket: ticket{next: NextEnrol, draft: &draftOf{via: ViaSetup}}}},
		{name: "token_setup", entry: pending{ticket: ticket{next: NextEnrol, draft: &draftOf{token: token, via: ViaSetup}}}, protected: true},
		{name: "invite", entry: pending{ticket: ticket{next: NextEnrol, draft: &draftOf{token: token, via: ViaInvite}}}, protected: true},
		{name: "user_ticket", entry: pending{ticket: ticket{next: NextEnrol}}, protected: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &reserveCount{}
			if _, err := tc.entry.reserve(t.Context(), hashShares{h: r}); err != nil {
				t.Fatalf("reserve = %v", err)
			}
			want := [2]int64{0, 1}
			if tc.protected {
				want = [2]int64{1, 0}
			}
			if got := [2]int64{r.protected.Load(), r.anonymous.Load()}; got != want {
				t.Errorf("protected, anonymous reservations = %v, want %v", got, want)
			}
		})
	}
}
