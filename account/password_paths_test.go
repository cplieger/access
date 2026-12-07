package account_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// passwordPath is one operation that sets a password a person chose, for
// the account named alice. arrange runs before the test holds the budget;
// set submits pw and answers the operation's error.
type passwordPath struct {
	arrange func(t *testing.T, f *sfFixture) func(pw string) error
	name    string
}

var passwordPaths = []passwordPath{
	{name: "SetupWithPassword", arrange: func(t *testing.T, f *sfFixture) func(string) error {
		return func(pw string) error {
			_, err := f.svc.SetupWithPassword(t.Context(), localClient, account.SetupPassword{Username: "alice", Password: access.NewSecret(pw)})
			return err
		}
	}},
	{name: "RegisterPassword", arrange: func(t *testing.T, f *sfFixture) func(string) error {
		mustOwner(t, f.mem, "root")
		return func(pw string) error {
			_, err := f.svc.RegisterPassword(t.Context(), localClient, account.Registration{Username: "alice", Password: access.NewSecret(pw)})
			return err
		}
	}},
	{name: "AcceptInvitePassword", arrange: func(t *testing.T, f *sfFixture) func(string) error {
		root := mustOwner(t, f.mem, "root")
		inv, err := f.svc.CreateInvite(t.Context(), f.sessionPrincipal(t, root, time.Now()), access.RoleUser, 0)
		if err != nil {
			t.Fatalf("CreateInvite = %v", err)
		}
		return func(pw string) error {
			_, err := f.svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: inv.Plaintext, Username: "alice", Password: access.NewSecret(pw)})
			return err
		}
	}},
	{name: "CreateUser", arrange: func(t *testing.T, f *sfFixture) func(string) error {
		mustOwner(t, f.mem, "root")
		return func(pw string) error {
			_, err := f.svc.CreateUser(t.Context(), account.OutOfBand("cli"), account.NewUser{Username: "alice", Password: access.NewSecret(pw)})
			return err
		}
	}},
	{name: "SetPassword", arrange: func(t *testing.T, f *sfFixture) func(string) error {
		mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		pr := f.sessionPrincipal(t, alice, time.Now())
		return func(pw string) error {
			_, err := f.svc.SetPassword(t.Context(), localClient, pr, access.NewSecret(goodPassword), access.NewSecret(pw))
			return err
		}
	}},
	{name: "SetCredentialPassword", arrange: func(t *testing.T, f *sfFixture) func(string) error {
		_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		return func(pw string) error {
			_, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(pw))
			return err
		}
	}},
}

// aliceHash is alice's stored password hash, the zero Hash when she has
// none or does not exist.
func aliceHash(t *testing.T, f *sfFixture) access.Hash {
	t.Helper()
	u, found, err := f.mem.UserByUsername(t.Context(), "alice")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	if !found {
		return access.Hash{}
	}
	return u.PasswordHash
}

// passwordPathFixture is one path's world under the rules every path
// shares: a forbidden word, the breach check failing closed against a fake
// that reports breached, open registration and token-free setup.
func passwordPathFixture(t *testing.T, wait time.Duration) *sfFixture {
	t.Helper()
	h := &hibp{breached: breachedPassword}
	r := account.Rules{
		ForbiddenWords:     []string{"grelot"},
		Breach:             account.BreachFailClosed,
		Registration:       account.RegistrationOpen,
		SetupTokenRequired: tokenless,
	}
	return newSF(t, r, pwOptions{wait: wait, edit: func(c *account.Config) { c.Breach = &http.Client{Transport: h} }})
}

const breachedPassword = "this-one-leaked-2019" // gitleaks:allow (test fixture password)

// TestPasswordPolicyEveryPath checks that every path setting a chosen
// password applies one policy and one hasher. NIST SP 800-63B-4 §3.1.1.2:
// at least 15 characters, at most a limit of at least 64, counted after
// Unicode normalisation, and refused when on a list of common or breached
// values or a context-specific word such as the username. RFC 9106 §4 and
// the OWASP Password Storage Cheat Sheet: every hash is Argon2id at the
// configured cost, which the process's one hash budget bounds.
func TestPasswordPolicyEveryPath(t *testing.T) {
	t.Parallel()
	nfd := func(n int) string { return strings.Repeat("e\u0301", n) }
	refused := []struct {
		name   string
		pw     string
		reason access.PasswordRejection
	}{
		{name: "fourteen_characters", pw: "fourteen-chars", reason: access.PasswordTooShort},
		{name: "fourteen_after_normalisation", pw: nfd(14), reason: access.PasswordTooShort},
		{name: "past_128_characters", pw: strings.Repeat("violet-harbor-9.", 8) + "x", reason: access.PasswordTooLong},
		{name: "the_username_repeated", pw: "Alice-alice-ALICE-1", reason: access.PasswordContainsUsername},
		{name: "a_forbidden_word_repeated", pw: "grelot-grelot-grelot", reason: access.PasswordContainsForbiddenWord},
		{name: "on_the_common_list", pw: "mailcreated5240", reason: access.PasswordCommon},
		{name: "breached", pw: breachedPassword, reason: access.PasswordBreached},
	}
	accepted := []struct{ name, pw string }{
		{name: "fifteen_characters", pw: "violet-harbor-9"},
		{name: "fifteen_after_normalisation", pw: nfd(15)},
		{name: "128_characters", pw: strings.Repeat("violet-harbor-9.", 8)},
	}
	for _, path := range passwordPaths {
		t.Run(path.name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range refused {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					f := passwordPathFixture(t, 0)
					set := path.arrange(t, f)
					hashed, before := f.counted.hashed.Load(), aliceHash(t, f)
					err := set(tc.pw)
					if pe, ok := errors.AsType[*access.PasswordError](err); !ok || pe.Reason != tc.reason {
						t.Errorf("%s(%q) = %v, want PasswordError %s", path.name, tc.pw, err, tc.reason)
					}
					if n := f.counted.hashed.Load() - hashed; n != 0 {
						t.Errorf("the refusal derived %d hashes, want none", n)
					}
					if !aliceHash(t, f).Equal(before) {
						t.Error("the refused password was stored")
					}
				})
			}
			for _, tc := range accepted {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					f := passwordPathFixture(t, 0)
					set := path.arrange(t, f)
					hashed := f.counted.hashed.Load()
					if err := set(tc.pw); err != nil {
						t.Fatalf("%s(%d code points) = %v, want accepted", path.name, len([]rune(tc.pw)), err)
					}
					if n := f.counted.hashed.Load() - hashed; n != 1 {
						t.Errorf("the accepted password took %d derivations through the Service's Hasher, want 1", n)
					}
					u, found, err := f.mem.UserByUsername(t.Context(), "alice")
					if err != nil || !found {
						t.Fatalf("UserByUsername(alice) = %v, %t", err, found)
					}
					if enc := u.PasswordHash.Reveal(); !strings.HasPrefix(enc, "$argon2id$v=19$m=7168,t=5,p=1$") {
						t.Errorf("stored hash %q, want Argon2id at the configured m=7168,t=5,p=1", enc)
					}
					if !f.verifies(t, u, tc.pw) {
						t.Error("the stored hash does not verify the chosen password")
					}
				})
			}
			// Every derivation draws on Config.Hasher's budget: with it held,
			// an acceptable password waits for it and is refused busy,
			// storing nothing.
			t.Run("budget_held", func(t *testing.T) {
				t.Parallel()
				f := passwordPathFixture(t, 20*time.Millisecond)
				set := path.arrange(t, f)
				before := aliceHash(t, f)
				f.holdBudget(t)
				if err := set(chosenPassword); !errors.Is(err, access.ErrHashBusy) {
					t.Errorf("%s with the hash budget held = %v, want access.ErrHashBusy", path.name, err)
				}
				if !aliceHash(t, f).Equal(before) {
					t.Error("a password was stored while the budget was held")
				}
			})
		})
	}
}
