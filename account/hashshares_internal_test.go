package account

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// reserveCount is a hashing that counts its protected derivations, its
// protected reservations and its anonymous work, and answers a permit that
// does nothing.
type reserveCount struct{ derived, protected, anonymous atomic.Int64 }

func (r *reserveCount) Hash(context.Context, string) (access.Hash, error) {
	r.derived.Add(1)
	return access.Hash{}, nil
}

func (r *reserveCount) HashAnonymous(context.Context, string) (access.Hash, error) {
	r.anonymous.Add(1)
	return access.Hash{}, nil
}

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
func (nopPermit) Release() {}

// TestBackedRefusesAbsentBacking pins that the protected share is reached
// only with a check's success. No backing, and each check's zero result, is
// errUnbacked for a compare and a derivation, with nothing reserved or
// derived; each success reserves one protected permit, or derives once.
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
			if _, err := (hashShares{h: r}).derive(t.Context(), tc.b, "pw"); !errors.Is(err, errUnbacked) {
				t.Errorf("derive = %v, want errUnbacked", err)
			}
			if n := r.derived.Load() + r.protected.Load() + r.anonymous.Load(); n != 0 {
				t.Errorf("derivations and reservations = %d, want 0", n)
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
			if _, err := (hashShares{h: r}).derive(t.Context(), tc.b, "pw"); err != nil {
				t.Errorf("derive = %v, want a hash", err)
			}
			if got := [3]int64{r.derived.Load(), r.protected.Load(), r.anonymous.Load()}; got != [3]int64{1, 1, 0} {
				t.Errorf("protected derivations and reservations, anonymous work = %v, want [1 1 0]", got)
			}
		})
	}
}

// TestDraftHashesByItsToken: a creation no checked token started, a
// registration or a tokenless setup, hashes in the anonymous share; one an
// invite or a setup token started, in the protected share; a later step of
// an existing user's ticket, in the protected share.
func TestDraftHashesByItsToken(t *testing.T) {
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
			if _, err := tc.entry.hash(t.Context(), hashShares{h: r}, "pw"); err != nil {
				t.Fatalf("hash = %v", err)
			}
			want := [3]int64{0, 0, 1}
			if tc.protected {
				want = [3]int64{1, 0, 0}
			}
			if got := [3]int64{r.derived.Load(), r.protected.Load(), r.anonymous.Load()}; got != want {
				t.Errorf("protected derivations and reservations, anonymous work = %v, want %v", got, want)
			}
		})
	}
}

// TestBackedDeriveTakesParamsCost: a protected derivation runs Params alone,
// so it takes Params' HashCost, not a compare's share. With a Previous set
// four times heavier and two compares held, the budget has room for a
// derivation but not for a third compare, and the derivation goes on.
func TestBackedDeriveTakesParamsCost(t *testing.T) {
	t.Parallel()
	params := access.Argon2Params{Memory: 7168, Iterations: 5, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	heavier := params
	heavier.Memory *= 4
	budget, err := access.NewHashBudget(2*access.HashCost(heavier) + 2*access.HashCost(params))
	if err != nil {
		t.Fatalf("NewHashBudget: %v", err)
	}
	h, err := access.NewHasher(access.HasherConfig{Params: params, Previous: []access.Argon2Params{heavier}, Budget: budget, Wait: 20 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	for range 2 {
		permit, err := h.Reserve(t.Context())
		if err != nil {
			t.Fatalf("Reserve: %v", err)
		}
		defer permit.Release()
	}
	if _, err := (hashShares{h: hasherOf{h}}).derive(t.Context(), liveSession{id: "s1"}, "pw"); err != nil {
		t.Errorf("derive with Params' cost free = %v, want a hash", err)
	}
}

// TestAnonymousDeriveTakesParamsCost: an anonymous derivation, a public
// registration's or a tokenless setup's, takes Params' HashCost too. With a
// Previous set four times heavier and one anonymous compare held, the
// anonymous share has room for a derivation but not for a second compare,
// and the derivation goes on.
func TestAnonymousDeriveTakesParamsCost(t *testing.T) {
	t.Parallel()
	params := access.Argon2Params{Memory: 7168, Iterations: 5, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	heavier := params
	heavier.Memory *= 4
	budget, err := access.NewHashBudget(2*access.HashCost(heavier) + access.HashCost(params))
	if err != nil {
		t.Fatalf("NewHashBudget: %v", err)
	}
	h, err := access.NewHasher(access.HasherConfig{Params: params, Previous: []access.Argon2Params{heavier}, Budget: budget, Wait: 20 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	permit, err := h.ReserveAnonymous(t.Context())
	if err != nil {
		t.Fatalf("ReserveAnonymous: %v", err)
	}
	defer permit.Release()
	for _, via := range []CreateVia{ViaRegistration, ViaSetup} {
		if _, err := (&draftOf{via: via}).hash(t.Context(), hashShares{h: hasherOf{h}}, "pw"); err != nil {
			t.Errorf("an anonymous %s derivation with Params' cost free = %v, want a hash", via, err)
		}
	}
}
