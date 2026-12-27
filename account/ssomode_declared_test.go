package account_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/masked"
)

// declaring is the edit declaring mode as Config.InitialSSOMode.
func declaring(mode account.SSOMode) func(*account.Config) {
	return func(c *account.Config) { c.InitialSSOMode = mode }
}

// startDeclared is a second Service over f's records declaring mode, as a
// restart after the app changed its declaration builds it.
func startDeclared(t *testing.T, f *oidcFixture, mode account.SSOMode) (*account.Service, error) {
	t.Helper()
	cfg := f.cfg
	cfg.InitialSSOMode = mode
	svc, err := account.New(t.Context(), otherProcess(t, cfg))
	if err == nil {
		t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	}
	return svc, err
}

// localSignIn is a password sign-in of name on svc, finished.
func localSignIn(t *testing.T, svc *account.Service, name string) error {
	t.Helper()
	_, err := completed(svc.PasswordLogin(t.Context(), localClient, account.Credentials{Username: name, Password: masked.NewSecret(goodPassword)}))
	return err
}

// Standard rule 1.14 and ASVS 5.0 16.5.3 (fail securely): a mode no write
// stored reads as the app's declared mode, never as the permissive one.
func TestUnsetModeReadsTheDeclaredMode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode   account.SSOMode
		signIn bool
	}{
		{account.SSOAlongside, true},
		{account.SSOForLinked, false},
		{account.SSOOnly, false},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			t.Parallel()
			f, root := modeFixture(t, pwOptions{edit: declaring(tc.mode)})
			linkedUser(t, f.pwFixture, "alice", "alice")
			if _, set := modeOf(t, f.mem); set {
				t.Fatal("the fixture stored a mode")
			}
			err := localSignIn(t, f.svc, "alice")
			if (err == nil) != tc.signIn || (err != nil && !errors.Is(err, account.ErrInvalidCredentials)) {
				t.Errorf("a linked non-owner's password sign-in = %v, want signed in %t, else ErrInvalidCredentials", err, tc.signIn)
			}
			if err := localSignIn(t, f.svc, root.Username); err != nil {
				t.Errorf("the owner's password sign-in = %v, want nil: owners are exempt", err)
			}
			if mode, set, err := f.svc.SSO(t.Context()); err != nil || mode != tc.mode || set {
				t.Errorf("SSO = %v, set %t, %v; want the declared %v, unset", mode, set, err, tc.mode)
			}
		})
	}
}

// Standard rule 1.14: the declared mode is in force from the first
// operation after New over a store that holds users, and a declaration a
// single-user Policy or an unwired provider cannot hold is refused at New.
func TestStartupReadsTheDeclaredMode(t *testing.T) {
	t.Parallel()
	t.Run("first_operation", func(t *testing.T) {
		t.Parallel()
		f, _ := modeFixture(t, pwOptions{})
		linkedUser(t, f.pwFixture, "alice", "alice")
		svc, err := startDeclared(t, f, account.SSOForLinked)
		if err != nil {
			t.Fatalf("New = %v", err)
		}
		if err := localSignIn(t, svc, "alice"); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("a linked non-owner's first sign-in under a declared for_linked = %v, want ErrInvalidCredentials", err)
		}
	})
	for _, tc := range []struct {
		name string
		edit func(*account.Config)
		says []string
	}{
		{name: "single_user", edit: func(c *account.Config) {
			c.Policy = account.SingleOwnerPolicy{}
			c.InitialSSOMode = account.SSOForLinked
		}, says: []string{"Config.InitialSSOMode", "for_linked", "single-user"}},
		{name: "unwired", edit: func(c *account.Config) {
			c.OIDC = account.OIDCMethod{}
			c.InitialSSOMode = account.SSOOnly
		}, says: []string{"Config.InitialSSOMode", "only", "Config.OIDC is unset"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, rigFor(t, "subject-y"), pwOptions{})
			cfg := f.cfg
			tc.edit(&cfg)
			svc, err := account.New(t.Context(), otherProcess(t, cfg))
			if err == nil {
				_ = svc.Shutdown(context.Background())
				t.Fatal("New accepted the declaration")
			}
			for _, s := range tc.says {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("New's error %q does not say %q", err, s)
				}
			}
		})
	}
}

// Standard rule 1.14: the mode changes only by an owner's session or the
// host, so an owner's stored choice wins over every later declaration.
func TestStoredChoiceOverridesTheDeclared(t *testing.T) {
	t.Parallel()
	f, root := modeFixture(t, pwOptions{edit: declaring(account.SSOForLinked)})
	linkedUser(t, f.pwFixture, "alice", "alice")
	pr, _ := f.signedInVia(t, root, access.MethodPassword)
	if err := f.svc.ApplySSO(t.Context(), account.As(pr), account.SSOAlongside); err != nil {
		t.Fatalf("ApplySSO(alongside) = %v", err)
	}
	if ev := eventsOf(f.events, account.EventSSOModeChanged); len(ev) != 1 || ev[0].PreviousSSOMode != account.SSOForLinked {
		t.Errorf("sso_mode_changed = %+v, want one from the declared for_linked", ev)
	}
	svc, err := startDeclared(t, f, account.SSOOnly)
	if err != nil {
		t.Fatalf("New declaring only = %v", err)
	}
	if mode, set, err := svc.SSO(t.Context()); err != nil || mode != account.SSOAlongside || !set {
		t.Errorf("SSO = %v, set %t, %v; want the owner's alongside, set", mode, set, err)
	}
	if err := localSignIn(t, svc, "alice"); err != nil {
		t.Errorf("a linked non-owner's sign-in under the owner's alongside = %v, want nil", err)
	}
}

// Standard rule 1.14 ("MUST be declared"): New refuses a wired provider
// with no declared mode, and a declaration outside the modes, naming the
// field; with single sign-on unwired nothing need be declared.
func TestNewRefusesAWiredConfigWithoutAMode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		edit   func(*account.Config)
		starts bool
	}{
		{name: "wired_unset", edit: declaring("")},
		{name: "wired_off_now_unset", edit: func(c *account.Config) {
			c.OIDC = oidc.Method(func() *oidc.Provider { return nil })
			c.InitialSSOMode = ""
		}},
		{name: "outside_the_modes", edit: declaring("nine")},
		{name: "unwired_unset", edit: func(c *account.Config) {
			c.OIDC = account.OIDCMethod{}
			c.InitialSSOMode = ""
		}, starts: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, rigFor(t, "subject-y"), pwOptions{})
			cfg := f.cfg
			tc.edit(&cfg)
			svc, err := account.New(t.Context(), otherProcess(t, cfg))
			if err == nil {
				t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
			}
			switch {
			case tc.starts && err != nil:
				t.Fatalf("New = %v, want started", err)
			case tc.starts:
				if mode, set, err := svc.SSO(t.Context()); err != nil || mode != account.SSOAlongside || set {
					t.Errorf("SSO unwired = %v, set %t, %v; want alongside, unset", mode, set, err)
				}
			case err == nil:
				t.Fatal("New started")
			case !strings.Contains(err.Error(), "Config.InitialSSOMode"):
				t.Errorf("New's error %q does not name Config.InitialSSOMode", err)
			}
		})
	}
}

// Standard rule 1.14 with ASVS 5.0 16.5.3: no zero value is a mode, so a
// field or record left unset never names one.
func TestSSOModeHasNoValidZero(t *testing.T) {
	t.Parallel()
	var zero account.SSOMode
	for _, m := range []account.SSOMode{account.SSOAlongside, account.SSOForLinked, account.SSOOnly} {
		if m == zero {
			t.Errorf("mode %q is the zero value", m)
		}
	}
	f, _ := modeFixture(t, pwOptions{})
	if err := f.svc.ApplySSO(t.Context(), socket, zero); !errors.Is(err, account.ErrUnknownSSOMode) {
		t.Errorf("ApplySSO of the zero SSOMode = %v, want ErrUnknownSSOMode", err)
	}
}

// Standard rule 1.14 with ASVS 5.0 16.5.3: a stored value that is no
// mode's name, such as a number an earlier release persisted (0, 1 and 2
// for alongside, for_linked and only) converted or written as text, is
// refused at New with its repair, never read as a mode.
func TestNewRefusesAStoredModeOutsideTheModes(t *testing.T) {
	t.Parallel()
	for name, stored := range map[string]account.SSOMode{
		"old_for_linked_converted": account.SSOMode(rune(1)),
		"old_only_converted":       account.SSOMode(rune(2)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, _ := modeFixture(t, pwOptions{})
			storeMode(t, f.mem, stored)
			_, err := startDeclared(t, f, account.SSOOnly)
			if err == nil || !strings.Contains(err.Error(), "no mode") || !strings.Contains(err.Error(), "with the app stopped") {
				t.Errorf("New over a stored %q = %v, want the refusal with its repair", stored, err)
			}
		})
	}
	t.Run("a_name", func(t *testing.T) {
		t.Parallel()
		f, _ := modeFixture(t, pwOptions{})
		storeMode(t, f.mem, account.SSOAlongside)
		if _, err := startDeclared(t, f, account.SSOOnly); err != nil {
			t.Errorf("New over a stored alongside = %v, want started", err)
		}
	})
}

// Standard rule 1.14 ("a change MUST end the sessions it forbids in the
// same write"): an owner's first ApplySSO changes from the declared mode,
// so loosening a declared SSOOnly withdraws the dormant temporary password
// it kept, as a loosening from a stored SSOOnly does.
func TestFirstApplyChangesFromTheDeclared(t *testing.T) {
	t.Parallel()
	f, _ := modeFixture(t, pwOptions{edit: declaring(account.SSOOnly)})
	u := mustUser(t, f.mem, "pk", access.RoleUser)
	addPasskey(t, f.mem, u, rpID)
	rec := access.TemporaryPassword{UserID: u.ID, Hash: access.NewHash("x"), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), Dormant: true}
	if err := f.mem.SetTemporaryPassword(t.Context(), rec); err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	rd, err := f.svc.SSOReadiness(t.Context(), socket, account.SSOAlongside)
	if err != nil || rd.TemporaryPasswordsWithdrawn != 1 || rd.MethodsRestored != 1 {
		t.Errorf("SSOReadiness(alongside) = %+v, %v; want one restored, one withdrawn", rd, err)
	}
	if err := f.svc.ApplySSO(t.Context(), socket, account.SSOAlongside); err != nil {
		t.Fatalf("ApplySSO(alongside) = %v", err)
	}
	if _, found, err := f.mem.TemporaryPasswordByUserID(t.Context(), u.ID); err != nil || found {
		t.Errorf("the dormant temporary password: found %t, %v; want it withdrawn", found, err)
	}
	if ev := eventsOf(f.events, account.EventTemporaryPasswordWithdrawn); len(ev) != 1 || ev[0].UserID != u.ID {
		t.Errorf("withdrawn events = %+v, want one for pk", ev)
	}
}
