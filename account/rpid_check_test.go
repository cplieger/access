package account_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

const movedRP = "new.example"

// strandedBy is the owners CheckRPID names for a move to rpID read through
// tx, or nil when it passes; any other error fails the test.
func strandedBy(t *testing.T, f *sfFixture, tx account.Tx, rpID string) []int64 {
	t.Helper()
	err := f.svc.CheckRPID(t.Context(), tx, rpID)
	if err == nil {
		return nil
	}
	re, ok := errors.AsType[*account.RPIDError](err)
	if !ok {
		t.Fatalf("CheckRPID(%q) = %v, want nil or an *RPIDError", rpID, err)
	}
	if re.RPID != rpID || !errors.Is(err, account.ErrLastMethod) {
		t.Errorf("CheckRPID(%q) = %+v, want its RPID %q and a match for ErrLastMethod", rpID, re, rpID)
	}
	return re.Owners
}

// TestCheckRPIDStrandsPasskeyOnlyOwner checks the guard of a relying-party
// ID change: a passkey is scoped to the RP ID it was registered under
// (WebAuthn Level 3 §4, "RP ID"), so a new ID, or none, leaves an owner
// whose only way in is passkeys of the old ID with no sign-in, and the
// owner is the one account no one else recovers (the standard's rule 1.13).
// CheckRPID names each such enabled owner, ascending, and no one else.
func TestCheckRPIDStrandsPasskeyOnlyOwner(t *testing.T) {
	t.Parallel()
	f := newSF(t, secondFactorRule(false), pwOptions{})
	storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP)
	pk := storeHolding(t, f, "pk", true, access.MethodPasskey)
	both := storeHolding(t, f, "both", true, access.MethodPasskey)
	addPasskey(t, f.mem, both.u, movedRP)
	linked := storeHolding(t, f, "linked", true, access.MethodPasskey, access.MethodOIDC)
	storeHolding(t, f, "admin", false, access.MethodPasskey)
	off := storeHolding(t, f, "off", true, access.MethodPasskey)
	off.u.Enabled = false
	if err := f.mem.UpdateUser(t.Context(), off.u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	want := []int64{pk.u.ID, linked.u.ID}
	slices.Sort(want)
	if got := strandedBy(t, f, f.mem, movedRP); !slices.Equal(got, want) {
		t.Errorf("CheckRPID(%q) names %v, want %v: the passkey-only owners, an owner's link counting for nothing", movedRP, got, want)
	}
	want = []int64{pk.u.ID, both.u.ID, linked.u.ID}
	slices.Sort(want)
	if got := strandedBy(t, f, f.mem, ""); !slices.Equal(got, want) {
		t.Errorf("CheckRPID(\"\") names %v, want %v: turning passkeys off strands every passkey-only owner", got, want)
	}
	if got := strandedBy(t, f, f.mem, f.rp.ID()); got != nil {
		t.Errorf("CheckRPID of the relying party in use names %v, want none", got)
	}
}

// TestCheckRPIDKeepsOwnerWithPassword checks that the guard counts every
// way in the last-method guard counts, so a move that leaves an owner a
// password or a live temporary password passes, and a password locked in
// both trust contexts is no way in. It names only an owner the move
// strands: one who signs in by no method now is not refused for it.
func TestCheckRPIDKeepsOwnerWithPassword(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		seed     func(*testing.T, *sfFixture, heldAccount)
		name     string
		holds    []access.Method
		stranded bool
	}{
		{name: "password_and_passkey", holds: []access.Method{access.MethodPassword, access.MethodPasskey}},
		{name: "temporary_password_and_passkey", holds: []access.Method{access.MethodPasskey}, seed: func(t *testing.T, f *sfFixture, h heldAccount) {
			issueTemp(t, f, socket, h.u)
		}},
		{name: "locked_password_and_passkey", holds: []access.Method{access.MethodPassword, access.MethodPasskey}, stranded: true, seed: func(t *testing.T, f *sfFixture, h heldAccount) {
			for _, trusted := range []bool{false, true} {
				lockPassword(t, f.mem, f.svc, h.u, trusted)
			}
		}},
		{name: "passkey_of_another_rp_only", seed: func(t *testing.T, f *sfFixture, h heldAccount) {
			addPasskey(t, f.mem, h.u, foreignRP)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, secondFactorRule(false), pwOptions{})
			h := storeHolding(t, f, "ann", true, tc.holds...)
			if tc.seed != nil {
				tc.seed(t, f, h)
			}
			var want []int64
			if tc.stranded {
				want = []int64{h.u.ID}
			}
			if got := strandedBy(t, f, f.mem, movedRP); !slices.Equal(got, want) {
				t.Errorf("CheckRPID(%q) names %v, want %v", movedRP, got, want)
			}
		})
	}
}

// TestCheckRPIDInCallersTx checks that the guard reads the caller's
// transaction, so an app's save decides on the writes ordered before it in
// its own Update: an owner whose password that Update removed is stranded
// there, while the committed store still holds the password.
func TestCheckRPIDInCallersTx(t *testing.T) {
	t.Parallel()
	f := newSF(t, secondFactorRule(false), pwOptions{})
	h := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodPasskey)
	errRollBack := errors.New("roll back")
	var inside []int64
	err := f.mem.Update(t.Context(), func(tx account.Tx) error {
		u := *h.u
		u.PasswordHash = access.Hash{}
		if err := tx.UpdateUser(t.Context(), &u); err != nil {
			return err
		}
		inside = strandedBy(t, f, tx, movedRP)
		return errRollBack
	})
	if !errors.Is(err, errRollBack) {
		t.Fatalf("Update = %v", err)
	}
	if !slices.Equal(inside, []int64{h.u.ID}) {
		t.Errorf("CheckRPID inside the Update that removed the password names %v, want the owner", inside)
	}
	if got := strandedBy(t, f, f.mem, movedRP); got != nil {
		t.Errorf("CheckRPID on the committed store names %v, want none", got)
	}
}

// listFails is a Tx whose user list fails.
type listFails struct{ account.Tx }

func (listFails) ListUsers(context.Context) ([]access.User, error) { return nil, errFault }

// TestCheckRPIDErrors checks the guard's failures: a store error is
// returned, never read as a pass, and a shut-down Service answers
// ErrServiceClosed.
func TestCheckRPIDErrors(t *testing.T) {
	t.Parallel()
	f := newSF(t, secondFactorRule(false), pwOptions{})
	storeHolding(t, f, "root", true, access.MethodPasskey)
	if err := f.svc.CheckRPID(t.Context(), listFails{f.mem}, movedRP); !errors.Is(err, errFault) {
		t.Errorf("CheckRPID over a failing store = %v, want its error", err)
	}
	if err := f.svc.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := f.svc.CheckRPID(t.Context(), f.mem, movedRP); !errors.Is(err, account.ErrServiceClosed) {
		t.Errorf("CheckRPID after Shutdown = %v, want ErrServiceClosed", err)
	}
}
