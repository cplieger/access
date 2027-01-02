package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
)

var keysAlone = []string{access.RightSignIn, access.RightBackups}

// What an app leaves to certain people is ticked on an API key alone: no person is
// given it, whoever they join by, and the first owner is not stored with it.
func TestRightsForKeysAlone(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	root, admin := mustOwner(t, f.mem, "root@home"), mustUser(t, f.mem, "admin@home", adminRights)
	bob := mustUser(t, f.mem, "bob@home", plainRights)
	for _, right := range keysAlone {
		if i := slices.IndexFunc(f.svc.Rights(), func(r account.Right) bool { return r.Name == right }); i < 0 || !f.svc.Rights()[i].KeysOnly || f.svc.Rights()[i].Label == "" {
			t.Errorf("Rights() says of %s %+v, want a label and keys alone", right, f.svc.Rights())
		}
		rights := []string{"read", right}
		p := f.sessionPrincipal(t, root, time.Now())
		_, made := f.svc.CreateUser(t.Context(), account.As(p), account.NewUser{Username: "new@home", Rights: rights})
		_, changed := f.svc.UpdateUser(t.Context(), p, bob.ID, account.UserChange{Rights: &rights})
		_, invited := f.svc.CreateInvite(t.Context(), p, account.NewUser{Username: "asked@home", Rights: rights}, 0, account.DeliverLink)
		for how, err := range map[string]error{"created": made, "changed": changed, "invited": invited} {
			if !errors.Is(err, account.ErrUnknownRight) {
				t.Errorf("a person %s with %s = %v, want ErrUnknownRight", how, right, err)
			}
		}
		rules := account.Rules{}
		rules.Registration, rules.RegistrationRights = account.RegistrationOpen, rights
		var re *account.RulesError
		if err := f.mem.View(t.Context(), func(tx account.Tx) error { return f.svc.CheckRules(t.Context(), tx, rules) }); !errors.As(err, &re) || re.Field != "RegistrationRights" {
			t.Errorf("rules that give a sign-up %s = %v, want them refused", right, err)
		}
	}
	for name, tc := range map[string]struct {
		who   *access.User
		right string
		want  string
	}{
		"owner_sign_in": {who: root, right: access.RightSignIn},
		"owner_backups": {who: root, right: access.RightBackups},
		"admin_backups": {who: admin, right: access.RightBackups},
		"admin_sign_in": {who: admin, right: access.RightSignIn, want: account.ReasonRightNotHeld},
		"user_backups":  {who: bob, right: access.RightBackups, want: account.ReasonRightNotHeld},
	} {
		_, err := f.svc.CreateAPIKey(t.Context(), account.OutOfBand("test"), tc.who.ID, account.NewKey{Label: name, Rights: []string{"read", tc.right}})
		if got := reason(err); got != tc.want || (tc.want == "") != (err == nil) {
			t.Errorf("%s: CreateAPIKey = %v, want %q", name, err, tc.want)
		}
	}
}

// The list says which rights stand on keys alone, and an app does not.
func TestAppNamesNoRightForKeysAlone(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	cfg := otherProcess(t, f.cfg)
	cfg.Rights = []account.Right{{Name: "fly", Label: "Fly", Allows: "Fly.", KeysOnly: true}}
	if _, err := account.New(t.Context(), cfg); err == nil {
		t.Error("account.New took a right of the app's own for keys alone")
	}
	without := relisted(t, f, slices.DeleteFunc(slices.Clone(appRights), func(r account.Right) bool { return r.KeysOnly || slices.Contains(keysAlone, r.Name) }))
	root := mustOwner(t, f.mem, "root@home")
	if _, err := without.svc.CreateAPIKey(t.Context(), account.OutOfBand("test"), root.ID, account.NewKey{Label: "setup", Rights: []string{access.RightSignIn}}); !errors.Is(err, account.ErrUnknownRight) {
		t.Errorf("a key with sign_in in an app that does not list it = %v, want ErrUnknownRight", err)
	}
	p := without.sessionPrincipal(t, root, time.Now())
	if !p.May(access.RightSignIn) || !p.May(access.RightBackups) {
		t.Error("an owner's session lacks what the app's list does not name")
	}
}

// An app whose list has nothing but the two for keys tells no people apart: nobody needs a
// right to join it, and a key needs none to be made.
func TestListOfKeysAlone(t *testing.T) {
	t.Parallel()
	base := newFixture(t, options{})
	root := mustOwner(t, base.mem, "root@home")
	f := relisted(t, base, []account.Right{{Name: access.RightSignIn}, {Name: access.RightBackups}})
	if _, err := f.svc.CreateUser(t.Context(), account.OutOfBand("test"), account.NewUser{Username: "new@home"}); err != nil {
		t.Errorf("a person without rights = %v, want them made", err)
	}
	if k, err := f.svc.CreateAPIKey(t.Context(), account.OutOfBand("test"), root.ID, account.NewKey{Label: "plain"}); err != nil || len(k.Key.Rights) != 0 {
		t.Errorf("a key without rights = %v, %v, want it made", k.Key.Rights, err)
	}
	if k, err := f.svc.CreateAPIKey(t.Context(), account.OutOfBand("test"), root.ID, account.NewKey{Label: "setup", Rights: keysAlone}); err != nil || !slices.Equal(k.Key.Rights, keysAlone) {
		t.Errorf("a key with both = %v, %v, want it made", k.Key.Rights, err)
	}
	rules := account.Rules{}
	rules.Registration = account.RegistrationOpen
	if err := f.mem.View(t.Context(), func(tx account.Tx) error { return f.svc.CheckRules(t.Context(), tx, rules) }); err != nil {
		t.Errorf("open sign-ups without rights = %v, want them taken", err)
	}
}

// Who managed users under a list that had it manages no backups by a key once it has not.
func TestBackupsWithoutUsersInTheList(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	mustOwner(t, f.mem, "root@home")
	admin := mustUser(t, f.mem, "admin@home", adminRights)
	ticked := account.NewKey{Label: "before", Rights: []string{"read", access.RightBackups}}
	before, err := f.svc.CreateAPIKey(t.Context(), account.OutOfBand("test"), admin.ID, ticked)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if got := f.svc.CountingRights(&before.Key, admin); !slices.Equal(got, ticked.Rights) {
		t.Errorf("CountingRights = %v, want %v", got, ticked.Rights)
	}
	without := relisted(t, f, slices.DeleteFunc(slices.Clone(appRights), func(r account.Right) bool { return r.Name == access.RightUsers }))
	if got := without.svc.CountingRights(&before.Key, admin); !slices.Equal(got, []string{"read"}) {
		t.Errorf("CountingRights without users in the list = %v, want read alone", got)
	}
	ticked.Label = "after"
	if _, err := without.svc.CreateAPIKey(t.Context(), account.OutOfBand("test"), admin.ID, ticked); reason(err) != account.ReasonRightNotHeld {
		t.Errorf("a new key with backups = %v, want %s", err, account.ReasonRightNotHeld)
	}
}

// Whoever turns the second factor on by a key has one of their own, as on the page.
func TestKeyTurnsTheSecondFactorOn(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	root := mustOwner(t, f.mem, "root@home")
	p := f.keyPrincipal(t, root, access.RightSignIn)
	if err := f.svc.CheckSecondFactorReady(t.Context(), f.mem, p); !errors.Is(err, account.ErrEnableWithoutSecondFactor) {
		t.Errorf("CheckSecondFactorReady without a factor = %v, want ErrEnableWithoutSecondFactor", err)
	}
	storeTOTP(t, f.mem, root)
	if err := f.svc.CheckSecondFactorReady(t.Context(), f.mem, p); err != nil {
		t.Errorf("CheckSecondFactorReady with an authenticator app = %v, want it passed", err)
	}
	if err := f.svc.CheckSecondFactorReady(t.Context(), f.mem, f.keyPrincipal(t, root, access.RightUsers)); !errors.Is(err, account.ErrEnableWithoutSecondFactor) {
		t.Errorf("CheckSecondFactorReady by a key without sign_in = %v, want it refused", err)
	}
}

// A replaced secret goes on for what a person may be given too, while the new one is
// unused, and never for what stands on keys alone.
func TestReplacedSecretInAWrite(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{rules: func() account.Rules { return account.Rules{KeyRotationOverlap: time.Hour} }})
	root := mustOwner(t, f.mem, "root@home")
	p := f.keyPrincipal(t, root, "read", access.RightSignIn, access.RightBackups)
	asks := func(when string, want map[string]bool) {
		t.Helper()
		for right, ok := range want {
			var got error
			if err := f.mem.View(t.Context(), func(tx account.Tx) error {
				got = f.svc.RequireRightIn(t.Context(), tx, p, right)
				return nil
			}); err != nil {
				t.Fatalf("View: %v", err)
			}
			if (got == nil) != ok || !ok && !errors.Is(got, account.ErrRightRequired) {
				t.Errorf("%s: RequireRightIn(%s) = %v, want it passed %t", when, right, got, ok)
			}
		}
	}
	asks("before", map[string]bool{"read": true, access.RightSignIn: true, access.RightBackups: true})
	rot, err := f.svc.RotateAPIKey(t.Context(), account.OutOfBand("test"), p.KeyID)
	if err != nil {
		t.Fatalf("RotateAPIKey: %v", err)
	}
	asks("in the overlap", map[string]bool{"read": true, access.RightSignIn: false, access.RightBackups: false})
	if err := f.mem.TouchAPIKey(t.Context(), rot.Key.ID, rot.Key.KeyHash, time.Now()); err != nil {
		t.Fatalf("TouchAPIKey: %v", err)
	}
	asks("once the new one is used", map[string]bool{"read": false, access.RightSignIn: false, access.RightBackups: false})
}

// A key that an owner gave the tick does what they could do, as long as they could.
func TestKeyWithSignIn(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		rights []string
		before func(t *testing.T, f *fixture, u *access.User, p access.Principal)
		ok     bool
	}{
		"ticked":     {rights: []string{access.RightSignIn}, ok: true},
		"not_ticked": {rights: []string{"read", access.RightUsers, access.RightAPIKeys, access.RightBackups}},
		"no_longer_an_owner": {rights: []string{access.RightSignIn}, before: func(t *testing.T, f *fixture, u *access.User, _ access.Principal) {
			t.Helper()
			u.Owner = false
			if err := f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}},
		"revoked": {rights: []string{access.RightSignIn}, before: func(t *testing.T, f *fixture, u *access.User, p access.Principal) {
			t.Helper()
			if err := f.mem.DeleteAPIKey(t.Context(), access.KeyRef{ID: p.KeyID, UserID: u.ID}); err != nil {
				t.Fatalf("DeleteAPIKey: %v", err)
			}
		}},
		"replaced": {rights: []string{access.RightSignIn}, before: func(t *testing.T, f *fixture, _ *access.User, p access.Principal) {
			t.Helper()
			if _, err := f.svc.RotateAPIKey(t.Context(), account.OutOfBand("test"), p.KeyID); err != nil {
				t.Fatalf("RotateAPIKey: %v", err)
			}
		}},
		"paused": {rights: []string{access.RightSignIn}, before: func(t *testing.T, f *fixture, u *access.User, p access.Principal) {
			t.Helper()
			if err := f.svc.PauseAPIKey(t.Context(), f.sessionPrincipal(t, u, time.Now()), p.KeyID); err != nil {
				t.Fatalf("PauseAPIKey: %v", err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{rules: func() account.Rules {
				r := account.Rules{}
				r.OIDC = oidc.Method(nil)
				return r
			}})
			mustOwner(t, f.mem, "second@home")
			root := mustOwner(t, f.mem, "root@home")
			p := f.keyPrincipal(t, root, tc.rights...)
			if tc.before != nil {
				tc.before(t, f, root, p)
			}
			var inside error
			if err := f.mem.View(t.Context(), func(tx account.Tx) error {
				inside = f.svc.RequireRightIn(t.Context(), tx, p, access.RightSignIn)
				return nil
			}); err != nil {
				t.Fatalf("View: %v", err)
			}
			if got := inside == nil; got != tc.ok || !tc.ok && !errors.Is(inside, account.ErrRightRequired) {
				t.Errorf("RequireRightIn = %v, want it passed %t", inside, tc.ok)
			}
			err := f.svc.ApplySSO(t.Context(), account.As(p), account.SSOAlongside)
			if got := err == nil; got != tc.ok {
				t.Errorf("ApplySSO by the key = %v, want it applied %t", err, tc.ok)
			}
			if _, set, _ := f.svc.SSO(t.Context()); set != tc.ok {
				t.Errorf("the mode was stored %t, want %t", set, tc.ok)
			}
			if !tc.ok {
				return
			}
			page, err := f.svc.SecurityLog(t.Context(), f.sessionPrincipal(t, root, time.Now()), account.LogFilter{})
			if err != nil || len(page.Entries) == 0 {
				t.Fatalf("SecurityLog = %+v, %v", page, err)
			}
			if e := page.Entries[0]; e.Event.Kind != account.EventSSOModeChanged || e.Event.Actor.KeyID != p.KeyID || e.Event.Actor.UserID != root.ID || e.IP != p.IP || !p.IP.IsValid() || e.ActorKeySuffix == "" {
				t.Errorf("the log has %+v, want the mode changed by the key from %s", e, p.IP)
			}
		})
	}
}
