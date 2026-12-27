package account_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
)

// settingsStore is an app's database that holds the app's own password
// switch beside the accounts: a switch an Update writes commits with it, or
// not at all.
type settingsStore struct {
	*faultStore
	mu       sync.Mutex
	password bool
}

// settingsTx is one Update over a settingsStore, holding the switch as
// that Update stages it.
type settingsTx struct {
	account.Tx
	password *bool
}

func (s *settingsStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	before := s.published.Load()
	var staged bool
	err := s.faultStore.Update(ctx, func(tx account.Tx) error {
		staged = s.passwordOn()
		return fn(&settingsTx{Tx: tx, password: &staged})
	})
	if s.published.Load() > before {
		s.mu.Lock()
		s.password = staged
		s.mu.Unlock()
	}
	return err
}

func (s *settingsStore) passwordOn() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.password
}

// methodUsable is the app's Rules.MethodUsable: a password signs in while
// the switch tx reads is on.
func (s *settingsStore) methodUsable(_ context.Context, tx account.Tx, _ *access.User, m access.Method) bool {
	if m != access.MethodPassword {
		return true
	}
	if st, ok := tx.(*settingsTx); ok {
		return *st.password
	}
	return s.passwordOn()
}

// recoveryFixture is a Service over a settingsStore whose switch starts
// off, with root, an owner holding goodPassword.
type recoveryFixture struct {
	*sfFixture
	settings *settingsStore
	root     *access.User
	calls    atomic.Int64 // EnablePassword calls
}

// switchOff names how the app keeps password sign-in off.
type switchOff string

const (
	viaMethodUsable switchOff = "method_usable"          // Rules.MethodUsable reads the stored switch
	viaDisableLogin switchOff = "disable_password_login" // Rules.DisablePasswordLogin publishes it
)

var switches = []switchOff{viaMethodUsable, viaDisableLogin}

func newRecovery(t *testing.T, off switchOff, edit func(*account.Config)) *recoveryFixture {
	t.Helper()
	fs := newFaultStore()
	f := &recoveryFixture{settings: &settingsStore{faultStore: fs}}
	r := account.Rules{DisablePasswordLogin: true}
	if off == viaMethodUsable {
		r = account.Rules{MethodUsable: f.settings.methodUsable}
	}
	f.sfFixture = newSF(t, r, pwOptions{store: fs, edit: func(c *account.Config) {
		c.Store = f.settings
		if edit != nil {
			edit(c)
		}
	}})
	f.root = passwordUser(t, f.mem, f.hasher, "root", goodPassword)
	f.root.Role, f.root.Owner = access.RoleAdmin, true
	if err := f.mem.UpdateUser(t.Context(), f.root); err != nil {
		t.Fatalf("UpdateUser(root): %v", err)
	}
	return f
}

// enable is an EnablePassword that turns the app's switch on in tx, and
// under viaDisableLogin publishes Rules with DisablePasswordLogin off, as
// an app whose Rules read that switch does.
func (f *recoveryFixture) enable(off switchOff) func(context.Context, account.Tx) error {
	return func(_ context.Context, tx account.Tx) error {
		f.calls.Add(1)
		st, ok := tx.(*settingsTx)
		if !ok {
			return errors.New("test: EnablePassword got no settings transaction")
		}
		*st.password = true
		if off == viaDisableLogin {
			f.set(account.Rules{})
		}
		return nil
	}
}

// passwordWorks reports whether the app's switches let a password sign in.
func (f *recoveryFixture) passwordWorks() bool {
	return f.settings.passwordOn() && !f.rules.Load().DisablePasswordLogin
}

// recover is an out-of-band RecoverOwner of root through enable.
func (f *recoveryFixture) recover(ctx context.Context, enable func(context.Context, account.Tx) error) (account.IssuedTemporaryPassword, error) {
	return f.svc.RecoverOwner(ctx, account.OutOfBand("socket"), f.root.ID, account.OwnerRecovery{EnablePassword: enable})
}

// requireUnwritten checks that a refused recovery left root's password, no
// temporary password, the switch off and no event.
func (f *recoveryFixture) requireUnwritten(t *testing.T) {
	t.Helper()
	if _, found := tempRecord(t, f.mem, f.root.ID); found {
		t.Error("the refused recovery stored a temporary password")
	}
	if !storedUser(t, f.mem, f.root.ID).PasswordHash.Equal(f.root.PasswordHash) {
		t.Error("the refused recovery cleared root's password")
	}
	if f.settings.passwordOn() {
		t.Error("the refused recovery committed the app's switch")
	}
	if evs := f.events.all(); len(evs) != 0 {
		t.Errorf("the refused recovery journalled %v", kinds(evs))
	}
}

// signInWith takes root from the temporary password through the
// set-credential step to a normal sign-in with the chosen password, on svc.
func signInWith(t *testing.T, f *recoveryFixture, svc *account.Service, temp string) {
	t.Helper()
	out, err := svc.PasswordLogin(t.Context(), clientAt(7), account.Credentials{Username: "root", Password: access.NewSecret(temp)})
	set := pending(t, out, err, account.NextSetCredential, access.MethodPassword).Ticket
	out, err = svc.SetCredentialPassword(t.Context(), clientAt(7), set, access.NewSecret(chosenPassword))
	if err != nil || out.CredentialSet == nil {
		t.Fatalf("SetCredentialPassword = %+v, %v; want the credential set", out, err)
	}
	out, err = svc.PasswordLogin(t.Context(), clientAt(8), account.Credentials{Username: "root", Password: access.NewSecret(chosenPassword)})
	requireSignedIn(t, out, err, f.root.ID)
}

// TestRecoverOwnerEnablesPasswordInSameWrite checks the owner recovery of
// the standard's rule 6.3 with password sign-in off: the out-of-band issue
// and the app's switch commit in one write, so the temporary password leads
// to a password the owner then signs in with.
func TestRecoverOwnerEnablesPasswordInSameWrite(t *testing.T) {
	t.Parallel()
	for _, off := range switches {
		t.Run(string(off), func(t *testing.T) {
			t.Parallel()
			f := newRecovery(t, off, nil)
			issued, err := f.recover(t.Context(), f.enable(off))
			if err != nil {
				t.Fatalf("RecoverOwner = %v", err)
			}
			if n := f.calls.Load(); n != 1 {
				t.Errorf("EnablePassword ran %d times, want once", n)
			}
			if !f.passwordWorks() {
				t.Error("password sign-in is still off after the recovery")
			}
			if got := kinds(f.events.all()); !slices.Equal(got, []account.EventKind{account.EventTemporaryPasswordSet}) {
				t.Errorf("the recovery journalled %v, want temporary_password_set", got)
			}
			signInWith(t, f, f.svc, issued.Password.Reveal())
		})
	}
	t.Run("already_on", func(t *testing.T) {
		t.Parallel()
		f := newRecovery(t, viaMethodUsable, nil)
		f.settings.mu.Lock()
		f.settings.password = true
		f.settings.mu.Unlock()
		issued, err := f.svc.RecoverOwner(t.Context(), account.OutOfBand("socket"), f.root.ID, account.OwnerRecovery{})
		if err != nil {
			t.Fatalf("RecoverOwner with password sign-in on and no callback = %v", err)
		}
		signInWith(t, f, f.svc, issued.Password.Reveal())
	})
}

// TestRecoverOwnerPasswordStaysOffRefuses checks that a recovery reports
// success only once the owner holds a usable way in: with password sign-in
// left off, it is ErrPasswordLoginDisabled and writes nothing.
func TestRecoverOwnerPasswordStaysOffRefuses(t *testing.T) {
	t.Parallel()
	errSettings := errors.New("test: the settings write failed")
	for _, off := range switches {
		t.Run(string(off), func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				enable func(context.Context, account.Tx) error
				want   error
				name   string
			}{
				{name: "no_callback", want: account.ErrPasswordLoginDisabled},
				{name: "callback_leaves_it_off", enable: func(context.Context, account.Tx) error { return nil }, want: account.ErrPasswordLoginDisabled},
				{name: "callback_fails", enable: func(_ context.Context, tx account.Tx) error {
					*tx.(*settingsTx).password = true
					return errSettings
				}, want: errSettings},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					f := newRecovery(t, off, nil)
					_, err := f.recover(t.Context(), tc.enable)
					if !errors.Is(err, tc.want) {
						t.Errorf("RecoverOwner = %v, want %v", err, tc.want)
					}
					if tc.want == errSettings && !errors.Is(err, access.ErrAuthBackend) {
						t.Errorf("a failed settings write = %v, want access.ErrAuthBackend", err)
					}
					f.requireUnwritten(t)
				})
			}
		})
	}
}

// TestRecoverOwnerInterruptedRetried checks that a recovery interrupted
// before its answer leaves the issue and the switch together, both written
// or neither, and that its retry issues a new secret that signs in.
func TestRecoverOwnerInterruptedRetried(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		interrupt func(*faultStore)
		name      string
	}{
		{name: "rolled_back", interrupt: func(s *faultStore) { s.failCall("SetTemporaryPassword") }},
		{name: "applied_unanswered", interrupt: (*faultStore).failAfterApply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRecovery(t, viaMethodUsable, nil)
			tc.interrupt(f.settings.faultStore)
			if _, err := f.recover(t.Context(), f.enable(viaMethodUsable)); !errors.Is(err, access.ErrAuthBackend) {
				t.Fatalf("the interrupted RecoverOwner = %v, want access.ErrAuthBackend", err)
			}
			first, held := tempRecord(t, f.mem, f.root.ID)
			if held != f.settings.passwordOn() {
				t.Fatalf("after the interruption: temporary password held %t, password switch on %t; want both or neither", held, f.settings.passwordOn())
			}
			issued, err := f.recover(t.Context(), f.enable(viaMethodUsable))
			if err != nil {
				t.Fatalf("the retried RecoverOwner = %v", err)
			}
			if second, _ := tempRecord(t, f.mem, f.root.ID); held && second.Hash.Equal(first.Hash) {
				t.Error("the retry kept the interrupted recovery's secret")
			}
			signInWith(t, f, f.svc, issued.Password.Reveal())
		})
	}
}

// TestRecoverOwnerProviderDown checks recovery for an owner linked to a
// provider that is unreachable under SSOOnly: it needs no provider, and the
// temporary password signs in on a Service started again over the same
// store.
func TestRecoverOwnerProviderDown(t *testing.T) {
	t.Parallel()
	f := newRecovery(t, viaMethodUsable, func(c *account.Config) {
		c.OIDC = oidc.Method(func() *oidc.Provider { return nil })
	})
	linkIdentity(t, f.mem, f.root, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "root-subject"})
	setMode(t, f.mem, account.SSOOnly)
	issued, err := f.recover(t.Context(), f.enable(viaMethodUsable))
	if err != nil {
		t.Fatalf("RecoverOwner with the provider down = %v", err)
	}
	cfg := otherProcess(t, f.cfg)
	restarted, err := account.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("account.New after the recovery: %v", err)
	}
	t.Cleanup(func() { _ = restarted.Shutdown(context.Background()) })
	signInWith(t, f, restarted, issued.Password.Reveal())
}

// TestRecoverOwnerTargetsOwnersOnly checks that the recovery, which may
// turn an install-wide switch on, serves only an enabled owner: any other
// target is refused before the app's write, and nothing is written.
func TestRecoverOwnerTargetsOwnersOnly(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		target func(t *testing.T, f *recoveryFixture) int64
		name   string
		reason string
	}{
		{name: "user", reason: account.ReasonNotOwner, target: func(t *testing.T, f *recoveryFixture) int64 {
			return passwordUser(t, f.mem, f.hasher, "alice", goodPassword).ID
		}},
		{name: "admin", reason: account.ReasonNotOwner, target: func(t *testing.T, f *recoveryFixture) int64 {
			return mustUser(t, f.mem, "admin", access.RoleAdmin).ID
		}},
		{name: "disabled_owner", reason: account.ReasonNotOwner, target: func(t *testing.T, f *recoveryFixture) int64 {
			u := mustOwner(t, f.mem, "former")
			u.Enabled = false
			if err := f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			return u.ID
		}},
		{name: "no_such_user", target: func(*testing.T, *recoveryFixture) int64 { return 1 << 40 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRecovery(t, viaMethodUsable, nil)
			id := tc.target(t, f)
			_, err := f.svc.RecoverOwner(t.Context(), account.OutOfBand("socket"), id, account.OwnerRecovery{EnablePassword: f.enable(viaMethodUsable)})
			switch {
			case tc.reason == "" && !errors.Is(err, account.ErrNotFound):
				t.Errorf("RecoverOwner = %v, want ErrNotFound", err)
			case tc.reason != "" && (!errors.Is(err, account.ErrPolicyRefused) || reason(err) != tc.reason):
				t.Errorf("RecoverOwner = %v, want reason %s", err, tc.reason)
			}
			if _, found := tempRecord(t, f.mem, id); found {
				t.Error("the refused recovery stored a temporary password")
			}
			if n := f.calls.Load(); n != 0 || f.settings.passwordOn() {
				t.Errorf("EnablePassword ran %d times for a refused target, switch on %t", n, f.settings.passwordOn())
			}
		})
	}
}

// TestSetTemporaryPasswordLeavesRules checks that an ordinary issue changes
// only its target and no install-wide rule: with password sign-in off, an
// owner's temporary password opens no step, and stays unspent.
func TestSetTemporaryPasswordLeavesRules(t *testing.T) {
	t.Parallel()
	f := newRecovery(t, viaDisableLogin, nil)
	issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("socket"), f.root.ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("SetTemporaryPassword = %v", err)
	}
	if f.passwordWorks() || f.settings.passwordOn() {
		t.Error("the issue changed the app's switches")
	}
	if _, err := f.step1(t.Context(), clientAt(7), "root", issued.Password.Reveal()); !errors.Is(err, account.ErrNoUsableMethod) {
		t.Errorf("the owner's temporary password with password sign-in off = %v, want ErrNoUsableMethod", err)
	}
	if _, found := tempRecord(t, f.mem, f.root.ID); !found {
		t.Error("the refused sign-in spent the temporary password")
	}
}
