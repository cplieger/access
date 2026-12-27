package account_test

import (
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/crockford"
)

// costlierHash is text hashed at twice fastParams' memory, a HashCost above
// the fixtures' hasher's.
func costlierHash(t *testing.T, text string) access.Hash {
	t.Helper()
	params := fastParams
	params.Memory *= 2
	h, err := access.NewHasher(access.HasherConfig{Params: params})
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	hash, err := h.Hash(t.Context(), text)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	return hash
}

// requireCostlierRefusals checks that rec holds n ERROR lines for a stored
// hash costlier than the hasher's parameters, each naming the fix.
func requireCostlierRefusals(t *testing.T, f *pwFixture, n int) {
	t.Helper()
	got := logRecords(t, f.logs, slog.LevelError, "costs more than the hasher's parameters")
	if len(got) != n {
		t.Errorf("ERROR lines for a costlier stored hash = %d, want %d", len(got), n)
	}
	for _, r := range got {
		if !strings.Contains(r.Message, "restore the parameters it was made with") {
			t.Errorf("ERROR %q names no fix, want it to say to restore the parameters", r.Message)
		}
	}
}

// TestUniformHashPermit: every verification holds one share of the hash
// budget, the configured profile's HashCost, so a held budget answers every
// account and an unknown name alike; a stored hash costlier than the
// profile is refused, and an older cheaper one verifies and is rehashed
// (RFC 9106 §3.2 step 2; OWASP Password Storage Cheat Sheet, "Upgrading the
// Work Factor").
func TestUniformHashPermit(t *testing.T) {
	t.Parallel()
	t.Run("held_budget_answers_alike", func(t *testing.T) {
		t.Parallel()
		budget, err := access.NewHashBudget(2 * access.HashCost(fastParams))
		if err != nil {
			t.Fatalf("NewHashBudget: %v", err)
		}
		p := newPW(t, pwOptions{budget: budget, wait: 50 * time.Millisecond})
		passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
		bob := passwordUser(t, p.mem, nil, "bob", "")
		bob.PasswordHash = costlierHash(t, goodPassword)
		if err := p.mem.UpdateUser(t.Context(), bob); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		held, err := p.hasher.Reserve(t.Context())
		if err != nil {
			t.Fatalf("Reserve: %v", err)
		}
		defer held.Release()
		for _, tc := range []struct{ name, user, password string }{
			{"unknown_name", "nobody", wrongPassword},
			{"wrong_password", "alice", wrongPassword},
			{"costlier_hash_wrong_password", "bob", wrongPassword},
			{"costlier_hash_right_password", "bob", goodPassword},
		} {
			if _, err := p.login(t.Context(), localClient, tc.user, tc.password); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Errorf("%s with one share free = %v, want ErrInvalidCredentials", tc.name, err)
			}
		}
		if n := p.counted.reserved.Load(); n != 4 {
			t.Errorf("hash permits reserved = %d, want one per attempt, 4", n)
		}
		if ss := sessionsOf(t, p.mem, bob.ID); len(ss) != 0 {
			t.Errorf("bob's sessions = %d, want none: a costlier stored hash never verifies", len(ss))
		}
		requireCostlierRefusals(t, p, 2)
	})
	t.Run("cheaper_profile_verifies_and_rehashes", func(t *testing.T) {
		t.Parallel()
		params := fastParams
		params.Memory *= 2
		budget, err := access.NewHashBudget(2 * access.HashCost(params))
		if err != nil {
			t.Fatalf("NewHashBudget: %v", err)
		}
		configured, err := access.NewHasher(access.HasherConfig{Params: params, Budget: budget, Wait: 50 * time.Millisecond})
		if err != nil {
			t.Fatalf("NewHasher: %v", err)
		}
		p := newPW(t, pwOptions{budget: budget, edit: func(c *account.Config) { c.Hasher = configured }})
		u := passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
		var held []*access.HashPermit
		for range 2 {
			permit, err := p.hasher.Reserve(t.Context())
			if err != nil {
				t.Fatalf("Reserve: %v", err)
			}
			held = append(held, permit)
		}
		_, err = p.login(t.Context(), localClient, "alice", goodPassword)
		for _, permit := range held {
			permit.Release()
		}
		if err != nil {
			t.Fatalf("sign-in on a cheaper older profile with one share free = %v, want a session", err)
		}
		if configured.NeedsRehash(storedUser(t, p.mem, u.ID).PasswordHash) {
			t.Error("the stored hash is still at the older profile, want it rehashed onto the configured one")
		}
	})
	t.Run("costlier_recovery_code_refused", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		u, ticket, _ := recoveryTicket(t, f, clientAt(1))
		if err := f.mem.SetRecoveryCode(t.Context(), access.RecoveryCode{UserID: u.ID, Hash: costlierHash(t, knownRecoveryCode)}); err != nil {
			t.Fatalf("SetRecoveryCode: %v", err)
		}
		_, err := f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, knownRecoveryShown)
		if ce, ok := errors.AsType[*account.CodeError](err); !ok || ce.Reason != account.ReasonCodeInvalid {
			t.Errorf("the right recovery code under a costlier stored hash = %v, want a CodeError of ReasonCodeInvalid", err)
		}
		requireCostlierRefusals(t, f.pwFixture, 1)
	})
	t.Run("costlier_temporary_password_refused_at_admin_link", func(t *testing.T) {
		t.Parallel()
		f, _, alice := adminLinkFixture(t, pwOptions{}, nil)
		issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		rec, found, err := f.mem.TemporaryPasswordByUserID(t.Context(), alice.ID)
		if err != nil || !found {
			t.Fatalf("TemporaryPasswordByUserID = %v, %v", found, err)
		}
		rec.Hash = costlierHash(t, crockford.Normalize(issued.Password.Reveal()))
		if err := f.mem.SetTemporaryPassword(t.Context(), rec); err != nil {
			t.Fatalf("SetTemporaryPassword: %v", err)
		}
		id := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-sub"}
		if err := f.adminLink(t, localClient, pendingOf(t, f.svc, id), "alice", issued.Password.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("an admin link with the right temporary password under a costlier stored hash = %v, want ErrInvalidCredentials", err)
		}
		if ss := sessionsOf(t, f.mem, alice.ID); len(ss) != 0 {
			t.Errorf("alice's sessions = %d, want none: nothing was linked", len(ss))
		}
		requireCostlierRefusals(t, f.pwFixture, 1)
	})
}
