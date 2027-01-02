package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// A backup brought into a new app leaves people nobody of whom is enabled. The
// app starts, asks for its owner as a new one does, and that person has the
// number they had, so what the app keeps for them is theirs again.
func TestSetupOfARestoredApp(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		as    string
		again bool // the owner is somebody of the backup
	}{"somebody_of_the_backup": {as: "alice@home", again: true}, "somebody_new": {as: "root@home"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mem := accesstest.Direct(accesstest.NewMemStore())
			people := map[string]*access.User{}
			for _, u := range []access.User{
				{Username: "alice@home", DisplayName: "Alice", OIDC: access.OIDCIdentity{Issuer: "https://idp.example", Subject: "a"}, RecoveryGeneration: 3, GrantGeneration: 5, MadeBy: []access.Maker{{UserID: 71}, {KeyID: 72}}},
				{Username: "bob@home", WaitingApproval: true},
				{Username: "off@home"},
			} {
				u.CreatedAt = time.Now()
				if err := mem.CreateUser(t.Context(), &u); err != nil {
					t.Fatalf("CreateUser: %v", err)
				}
				people[u.Username] = &u
			}
			// A store may hold more than a backup does.
			alice := people["alice@home"].ID
			stale := access.NewHash("alice's old key")
			for what, err := range map[string]error{
				"key":      mem.CreateAPIKey(t.Context(), &access.Key{UserID: alice, KeyHash: stale, Rights: []string{"read"}, CreatedAt: time.Now()}),
				"totp":     mem.SetTOTP(t.Context(), access.TOTP{UserID: alice, Sealed: "sealed", CreatedAt: time.Now()}),
				"password": mem.SetTemporaryPassword(t.Context(), access.TemporaryPassword{UserID: alice, Hash: stale, ExpiresAt: time.Now().Add(time.Hour)}),
			} {
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
			}
			fs := newFaultStore()
			fs.mem = mem
			f := newFixture(t, options{store: fs, rules: rulesWith(func(r *account.Rules) {
				r.SetupTokenRequired = tokenless
				r.Registration, r.RegistrationRights = account.RegistrationOpen, []string{"read"}
			})})
			st, err := f.svc.State(t.Context(), localClient)
			if err != nil || !st.SetupRequired || !st.Restored {
				t.Fatalf("State of a restored app = %+v, %v; want setup required and the backup said", st, err)
			}
			if _, err := f.svc.RegisterPassword(t.Context(), localClient, account.Registration{Username: "eve@home", Password: masked.NewSecret(goodPassword)}); !errors.Is(err, account.ErrRegistrationClosed) {
				t.Errorf("a sign-up before the owner = %v, want ErrRegistrationClosed", err)
			}
			if _, err := f.svc.PasswordLogin(t.Context(), clientAt(9), account.Credentials{Username: "alice@home", Password: masked.NewSecret("not alice's")}); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Errorf("a wrong password before the setup = %v, want ErrInvalidCredentials", err)
			}
			set := account.SetupPassword{Username: tc.as, Password: masked.NewSecret(goodPassword)}
			if _, err := f.svc.SetupWithPassword(t.Context(), localClient, set); !errors.Is(err, account.ErrSetupTokenRequired) {
				t.Fatalf("setup of a restored app at home with no token = %v, want ErrSetupTokenRequired", err)
			}
			if set.Token, err = f.svc.IssueSetupToken(t.Context(), account.OutOfBand("cli"), 0); err != nil {
				t.Fatalf("IssueSetupToken: %v", err)
			}
			in, err := completed(f.svc.SetupWithPassword(t.Context(), localClient, set))
			if err != nil {
				t.Fatalf("SetupWithPassword: %v", err)
			}
			if st, stErr := f.svc.State(t.Context(), localClient); stErr != nil || st.Restored {
				t.Errorf("State after the setup = %+v, %v; want nothing said of the backup any more", st, stErr)
			}
			owner := storedUser(t, mem, in.User.ID)
			if !owner.Owner || !owner.Enabled || owner.WaitingApproval || !owner.OIDC.IsZero() || owner.DisplayName != "" {
				t.Errorf("the owner = %+v, want an enabled owner with nothing of the backup but the number", owner)
			}
			if was := people[tc.as]; tc.again && (was == nil || owner.ID != was.ID) {
				t.Errorf("the owner's number = %d, want the one of the backup, %+v", owner.ID, was)
			}
			if way := people["alice@home"].MadeBy; slices.Equal(owner.MadeBy, way) != tc.again || !tc.again && owner.MadeBy != nil {
				t.Errorf("the owner came by %v, want the way of the backup, %v: %t", owner.MadeBy, way, tc.again)
			}
			if tc.again && (owner.RecoveryGeneration <= 3 || owner.GrantGeneration <= 5) {
				t.Errorf("the owner's generations = %d, %d; want both above the stored 3 and 5, or what alice gave counts again", owner.RecoveryGeneration, owner.GrantGeneration)
			}
			_, key, keyErr := mem.APIKeyByHash(t.Context(), stale)
			_, app, appErr := mem.TOTPByUserID(t.Context(), alice)
			_, temp, tempErr := mem.TemporaryPasswordByUserID(t.Context(), alice)
			if err := errors.Join(keyErr, appErr, tempErr); err != nil || (key || app || temp) == tc.again {
				t.Errorf("alice's old key, app and temporary password are there: %t, %t, %t, %v; want them gone with her number taken", key, app, temp, err)
			}
			if n, err := mem.PruneAuthFailures(t.Context(), nil); err != nil || (n == 0) != tc.again {
				t.Errorf("failure records of before the setup: %d, %v; want alice's gone with her number taken", n, err)
			}
			for _, name := range []string{"bob@home", "off@home"} {
				if u := storedUser(t, mem, people[name].ID); u.Enabled || u.WaitingApproval != (name == "bob@home") {
					t.Errorf("%s after the setup = %+v, want as restored", name, u)
				}
			}
			if _, err := f.svc.SetupWithPassword(t.Context(), localClient, account.SetupPassword{Username: "bob@home", Password: masked.NewSecret(goodPassword)}); !errors.Is(err, account.ErrSetupComplete) {
				t.Errorf("a second setup = %v, want ErrSetupComplete", err)
			}
		})
	}
}

// A backup may bring no people and other data: its app asks everybody for the
// token all the same.
func TestSetupOfARestoredAppWithNobody(t *testing.T) {
	t.Parallel()
	mem := accesstest.Direct(accesstest.NewMemStore())
	at := time.Now()
	if err := mem.AppendLog(t.Context(), &account.LogEntry{At: at, Class: account.LogClassChange, Event: account.Event{At: at, Kind: account.EventAccountsRestored, Actor: account.EventActor{OutOfBand: "restore"}}}); err != nil {
		t.Fatalf("AppendLog: %v", err)
	}
	fs := newFaultStore()
	fs.mem = mem
	f := newFixture(t, options{store: fs, rules: rulesWith(func(r *account.Rules) { r.SetupTokenRequired = tokenless })})
	if st, err := f.svc.State(t.Context(), localClient); err != nil || !st.SetupRequired || !st.SetupTokenRequired || !st.Restored {
		t.Errorf("State = %+v, %v; want a setup that needs the token and says that a backup is back", st, err)
	}
	if _, err := f.svc.SetupWithPassword(t.Context(), localClient, account.SetupPassword{Username: "eve@home", Password: masked.NewSecret(goodPassword)}); !errors.Is(err, account.ErrSetupTokenRequired) {
		t.Errorf("setup with no token = %v, want ErrSetupTokenRequired", err)
	}
}
