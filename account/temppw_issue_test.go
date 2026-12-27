package account_test

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// shownForm is the display form: four groups of four Crockford
// symbols (crockford.com/base32.html: no I, L, O or U), joined by dashes.
var shownForm = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}$`)

// issueFixture is a second-factor fixture whose Rules carry the key
// scopes.
func issueFixture(t *testing.T, r account.Rules, policy account.Policy) *sfFixture {
	t.Helper()
	r.Scopes = keyRules().Scopes
	return newSF(t, r, pwOptions{options: keyOptions(options{}, policy)})
}

// tempRecord is userID's stored temporary password.
func tempRecord(t testing.TB, s account.Store, userID int64) (access.TemporaryPassword, bool) {
	t.Helper()
	rec, found, err := accesstest.Direct(s).TemporaryPasswordByUserID(t.Context(), userID)
	if err != nil {
		t.Fatalf("TemporaryPasswordByUserID: %v", err)
	}
	return rec, found
}

func setMode(t testing.TB, s account.Store, mode account.SSOMode) {
	t.Helper()
	if err := accesstest.Direct(s).SetSSOMode(t.Context(), mode); err != nil {
		t.Fatalf("SetSSOMode: %v", err)
	}
}

func kinds(evs []account.Event) []account.EventKind {
	out := make([]account.EventKind, len(evs))
	for i := range evs {
		out[i] = evs[i].Kind
	}
	return out
}

// loaded is a user holding a password, a TOTP record, a recovery code, a
// passkey, a key, a session and a password lock, so an issue's effect on
// each shows.
type loaded struct {
	user    *access.User
	passkey access.PasskeyCredential
	key     access.Key
	session access.Session
}

func loadUser(t *testing.T, f *sfFixture, name string) loaded {
	t.Helper()
	u := passwordUser(t, f.mem, f.hasher, name, goodPassword)
	storeTOTP(t, f.mem, u)
	storeRecoveryCode(t, f.mem, u)
	lockPassword(t, f.mem, f.svc, u, false)
	_, key := f.keyPrincipalFor(t, nil, u, time.Time{}, nil)
	return loaded{user: u, passkey: addPasskey(t, f.mem, u, f.rp.ID()), key: key, session: putSession(t, f.mem, liveSession(t, u))}
}

// TestSetTemporaryPassword checks what issuing does and the secret's
// form.
func TestSetTemporaryPassword(t *testing.T) {
	t.Parallel()
	// A usable user's password, TOTP and recovery code go, with the
	// keys, sessions and locks; the passkeys stay without ResetSecondFactor.
	t.Run("usable", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		l := loadUser(t, f, "alice@home")
		before := time.Now()
		issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), l.user.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("SetTemporaryPassword = %v, want nil", err)
		}
		if !shownForm.MatchString(issued.Password.Reveal()) {
			t.Errorf("Password = %q, want XXXX-XXXX-XXXX-XXXX in Crockford's alphabet", issued.Password.Reveal())
		}
		// 24 hours by default.
		if d := issued.ExpiresAt.Sub(before); d < 24*time.Hour-time.Minute || d > 24*time.Hour+time.Minute {
			t.Errorf("ExpiresAt is %v after the call, want 24h", d)
		}
		if issued.Dormant || issued.PasswordKept {
			t.Errorf("Dormant, PasswordKept = %t, %t, want false, false", issued.Dormant, issued.PasswordKept)
		}
		rec, found := tempRecord(t, f.mem, l.user.ID)
		if !found {
			t.Fatal("no temporary password stored")
		}
		if rec.Dormant || !rec.ExpiresAt.Equal(issued.ExpiresAt) {
			t.Errorf("record = %+v, want a usable record expiring at %v", rec, issued.ExpiresAt)
		}
		// Hashed with the password hasher in the normalised form.
		canonical := strings.ReplaceAll(issued.Password.Reveal(), "-", "")
		if ok, _, verr := f.hasher.Verify(t.Context(), canonical, rec.Hash); verr != nil || !ok {
			t.Errorf("the record's hash does not verify the secret without dashes: %t, %v", ok, verr)
		}
		if ok, _, _ := f.hasher.Verify(t.Context(), issued.Password.Reveal(), rec.Hash); ok {
			t.Error("the record's hash verifies the dashed display form, want only the normalised one")
		}
		if u := storedUser(t, f.mem, l.user.ID); !u.PasswordHash.IsZero() {
			t.Error("the user's password survived the issue")
		}
		if _, held := totpRecord(t, f.mem, l.user.ID); !held {
			t.Error("the issue deleted the user's TOTP without ResetSecondFactor")
		}
		if _, held, _ := f.mem.RecoveryCodeByUserID(t.Context(), l.user.ID); !held {
			t.Error("the issue deleted the user's recovery code without ResetSecondFactor")
		}
		if pks, _ := f.mem.PasskeysByUserID(t.Context(), l.user.ID); len(pks) != 1 {
			t.Errorf("passkeys = %d, want the one kept without ResetSecondFactor", len(pks))
		}
		if keys, _ := f.mem.ListAPIKeysByUserID(t.Context(), l.user.ID); len(keys) != 0 {
			t.Errorf("keys = %d, want none without KeepKeys", len(keys))
		}
		if n := len(sessionsOf(t, f.mem, l.user.ID)); n != 0 {
			t.Errorf("sessions = %d, want none", n)
		}
		if _, locked := record(t, f.mem, f.svc, "alice@home", false); locked {
			t.Error("the password lock survived the issue")
		}
		evs := f.events.all()
		want := []account.EventKind{account.EventTemporaryPasswordSet, account.EventKeyRevoked, account.EventUserSessionsRevoked}
		if !slices.Equal(kinds(evs), want) {
			t.Fatalf("events = %v, want %v", kinds(evs), want)
		}
		if evs[1].KeyID != l.key.ID || !slices.Equal(evs[2].SessionIDs, []string{l.session.ID}) {
			t.Errorf("key_revoked names %d, sessions %v; want %d, [%s]", evs[1].KeyID, evs[2].SessionIDs, l.key.ID, l.session.ID)
		}
		for i := range evs {
			if evs[i].UserID != l.user.ID || evs[i].Actor != (account.EventActor{OutOfBand: "cli"}) {
				t.Errorf("event %s = user %d by %+v, want alice by cli", evs[i].Kind, evs[i].UserID, evs[i].Actor)
			}
		}
	})
	// ResetSecondFactor deletes them, journalling passkey_removed for
	// each; KeepKeys keeps the keys.
	t.Run("options", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		l := loadUser(t, f, "alice@home")
		if _, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), l.user.ID, account.TemporaryPasswordOptions{ResetSecondFactor: true, KeepKeys: true}); err != nil {
			t.Fatalf("SetTemporaryPassword = %v", err)
		}
		if pks, _ := f.mem.PasskeysByUserID(t.Context(), l.user.ID); len(pks) != 0 {
			t.Errorf("passkeys = %d, want none under ResetSecondFactor", len(pks))
		}
		if keys, _ := f.mem.ListAPIKeysByUserID(t.Context(), l.user.ID); len(keys) != 1 {
			t.Errorf("keys = %d, want the one KeepKeys keeps", len(keys))
		}
		removed := eventsOf(f.events, account.EventPasskeyRemoved)
		if len(removed) != 1 || removed[0].PasskeyID != l.passkey.ID || len(eventsOf(f.events, account.EventKeyRevoked)) != 0 {
			t.Errorf("events = %v, want one passkey_removed for %d and no key_revoked", kinds(f.events.all()), l.passkey.ID)
		}
	})
	// At most 7 days; a negative lifetime is refused, and a refusal
	// writes nothing.
	t.Run("ttl", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		for _, tc := range []struct {
			name string
			ttl  time.Duration
			want error
		}{
			{"above_7_days", 7*24*time.Hour + time.Second, account.ErrTTLTooLong},
			{"negative", -time.Second, account.ErrTTLNegative},
		} {
			if _, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), u.ID, account.TemporaryPasswordOptions{TTL: tc.ttl}); !errors.Is(err, tc.want) {
				t.Errorf("%s: SetTemporaryPassword = %v, want %v", tc.name, err, tc.want)
			}
		}
		if _, found := tempRecord(t, f.mem, u.ID); found || storedUser(t, f.mem, u.ID).PasswordHash.IsZero() {
			t.Error("a refused lifetime wrote the issue")
		}
		before := time.Now()
		issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), u.ID, account.TemporaryPasswordOptions{TTL: 7 * 24 * time.Hour})
		if err != nil {
			t.Fatalf("a 7-day SetTemporaryPassword = %v, want nil", err)
		}
		if d := issued.ExpiresAt.Sub(before); d < 7*24*time.Hour-time.Minute || d > 7*24*time.Hour+time.Minute {
			t.Errorf("ExpiresAt is %v after the call, want 7 days", d)
		}
	})
	// Issuing replaces any earlier record.
	t.Run("replaces", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		first, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), u.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("SetTemporaryPassword = %v", err)
		}
		second, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), u.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("a second SetTemporaryPassword = %v", err)
		}
		rec, _ := tempRecord(t, f.mem, u.ID)
		strip := func(s access.Secret) string { return strings.ReplaceAll(s.Reveal(), "-", "") }
		if first.Password.Reveal() == second.Password.Reveal() {
			t.Fatal("two issues drew the same secret")
		}
		if ok, _, _ := f.hasher.Verify(t.Context(), strip(first.Password), rec.Hash); ok {
			t.Error("the first secret still matches the stored record")
		}
		if ok, _, _ := f.hasher.Verify(t.Context(), strip(second.Password), rec.Hash); !ok {
			t.Error("the stored record is not the second secret's")
		}
	})
	t.Run("missing_user", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		if _, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), 999999, account.TemporaryPasswordOptions{}); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("SetTemporaryPassword of a missing user = %v, want ErrNotFound", err)
		}
	})
}

// TestSetTemporaryPasswordDormant: a temporary password beside dormant
// methods, and the refusal of a linked non-owner.
func TestSetTemporaryPasswordDormant(t *testing.T) {
	t.Parallel()
	identity := access.OIDCIdentity{Issuer: "https://idp.example.com", Subject: "alice@home"}
	// Under SSOOnly an unlinked non-owner's password, TOTP and
	// recovery code stay, and the record carries Dormant.
	t.Run("unlinked_under_sso_only", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		setMode(t, f.mem, account.SSOOnly)
		l := loadUser(t, f, "alice@home")
		lockMethod(t, f, "alice@home", access.MethodTOTP, false)
		issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), l.user.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("SetTemporaryPassword = %v, want nil", err)
		}
		// NIST SP 800-63B-4 sec. 3.2.2: a kept method keeps its lock, since
		// nothing bound it again.
		for _, m := range []access.Method{access.MethodPassword, access.MethodTOTP} {
			if rec, found := failureOf(t, f.mem, f.svc, "alice@home", m, false); !found || !rec.Locked {
				t.Errorf("the dormant %s's record after the issue = %+v (found %t), want its lock kept", m, rec, found)
			}
		}
		if !issued.Dormant || !issued.PasswordKept {
			t.Errorf("Dormant, PasswordKept = %t, %t, want true, true", issued.Dormant, issued.PasswordKept)
		}
		if rec, _ := tempRecord(t, f.mem, l.user.ID); !rec.Dormant {
			t.Error("the record is not Dormant")
		}
		if storedUser(t, f.mem, l.user.ID).PasswordHash.IsZero() {
			t.Error("the dormant password went")
		}
		if _, held := totpRecord(t, f.mem, l.user.ID); !held {
			t.Error("the dormant TOTP went")
		}
		if _, held, _ := f.mem.RecoveryCodeByUserID(t.Context(), l.user.ID); !held {
			t.Error("the dormant recovery code went")
		}
		// The explicit options still apply.
		if keys, _ := f.mem.ListAPIKeysByUserID(t.Context(), l.user.ID); len(keys) != 0 {
			t.Errorf("keys = %d, want none without KeepKeys", len(keys))
		}
		if n := len(sessionsOf(t, f.mem, l.user.ID)); n != 0 {
			t.Errorf("sessions = %d, want none", n)
		}
	})
	// password_kept is the Update's fact, false for a dormant user
	// holding no password.
	t.Run("no_password_kept", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		setMode(t, f.mem, account.SSOOnly)
		u := mustUser(t, f.mem, "alice@home", access.RoleUser)
		issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), u.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("SetTemporaryPassword = %v", err)
		}
		if !issued.Dormant || issued.PasswordKept {
			t.Errorf("Dormant, PasswordKept = %t, %t, want true, false", issued.Dormant, issued.PasswordKept)
		}
	})
	// A linked non-owner under SSOForLinked and SSOOnly is refused
	// (ErrSSOOnly, linked), and nothing is written.
	for _, mode := range []account.SSOMode{account.SSOForLinked, account.SSOOnly} {
		t.Run("linked_under_"+mode.String(), func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, account.Rules{}, nil)
			mustOwner(t, f.mem, "root@home")
			setMode(t, f.mem, mode)
			u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			linkIdentity(t, f.mem, u, identity)
			sess := putSession(t, f.mem, liveSession(t, u))
			_, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), u.ID, account.TemporaryPasswordOptions{})
			if !errors.Is(err, account.ErrSSOLinked) || !errors.Is(err, account.ErrSSOOnly) {
				t.Errorf("SetTemporaryPassword = %v, want ErrSSOLinked matching ErrSSOOnly", err)
			}
			if _, found := tempRecord(t, f.mem, u.ID); found {
				t.Error("the refusal stored a record")
			}
			if storedUser(t, f.mem, u.ID).PasswordHash.IsZero() || len(sessionsOf(t, f.mem, u.ID)) != 1 || sess.ID == "" {
				t.Error("the refusal changed the user")
			}
		})
	}
	// A linked user under SSOAlongside, and an owner under SSOOnly, are
	// usable: the issue takes the usable arm.
	t.Run("usable_linked", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		root := mustOwner(t, f.mem, "root@home")
		mustOwner(t, f.mem, "second@home")
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		linkIdentity(t, f.mem, u, identity)
		if issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), u.ID, account.TemporaryPasswordOptions{}); err != nil || issued.Dormant {
			t.Errorf("a linked user under alongside = %+v, %v, want a usable issue", issued, err)
		}
		setMode(t, f.mem, account.SSOOnly)
		linkIdentity(t, f.mem, root, access.OIDCIdentity{Issuer: identity.Issuer, Subject: "root@home"})
		if issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), root.ID, account.TemporaryPasswordOptions{}); err != nil || issued.Dormant {
			t.Errorf("a linked owner under only = %+v, %v, want a usable issue", issued, err)
		}
	})
}

// TestSetTemporaryPasswordWho checks the admin channel's issue for an
// owner and a regular user alike, and that the app's Policy still decides
// it (the security standard's rule 9.3).
func TestSetTemporaryPasswordWho(t *testing.T) {
	t.Parallel()
	opts := account.TemporaryPasswordOptions{}
	t.Run("owner_and_user", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		root := mustOwner(t, f.mem, "root@home")
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		for _, u := range []*access.User{root, alice} {
			if _, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), u.ID, opts); err != nil {
				t.Errorf("an out-of-band issue for %s = %v, want nil", u.Username, err)
			}
		}
		if evs := eventsOf(f.events, account.EventTemporaryPasswordSet); len(evs) != 2 || evs[0].Actor.OutOfBand != "cli" || evs[1].Actor.OutOfBand != "cli" {
			t.Errorf("temporary_password_set = %+v, want two by the cli channel", evs)
		}
	})
	t.Run("single_owner", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, account.SingleOwnerPolicy{})
		owner := mustOwner(t, f.mem, "owner@home")
		if _, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), owner.ID, opts); err != nil {
			t.Errorf("an out-of-band issue for the owner = %v, want nil", err)
		}
	})
	t.Run("policy_refuses", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, refuseAll{})
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		if _, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, opts); reason(err) != "refuse_all" {
			t.Errorf("an issue the Policy refuses = %v, want refuse_all", err)
		}
		if _, found := tempRecord(t, f.mem, alice.ID); found || storedUser(t, f.mem, alice.ID).PasswordHash.IsZero() {
			t.Error("the refused issue wrote")
		}
	})
}

// TestTemporaryPasswordIsAWayIn checks the last-method guard: a live
// temporary password counts as a way in whatever DisablePasswordLogin says,
// and an expired one does not.
func TestTemporaryPasswordIsAWayIn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		rules   account.Rules
		expires time.Duration
		owner   bool
		locked  bool
		want    bool
	}{
		{name: "live", expires: time.Hour, want: true},
		{name: "live_password_login_off", rules: account.Rules{DisablePasswordLogin: true}, expires: time.Hour, want: true},
		{name: "owner_password_login_off", rules: account.Rules{DisablePasswordLogin: true}, expires: time.Hour, owner: true},
		{name: "nothing_to_set", rules: account.Rules{DisablePasswordLogin: true, MethodUsable: refusePasskeys}, expires: time.Hour},
		{name: "locked_in_both_contexts", expires: time.Hour, locked: true},
		{name: "expired", expires: -time.Second, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, tc.rules, nil)
			mustOwner(t, f.mem, "root@home")
			u := mustUser(t, f.mem, "alice@home", access.RoleUser)
			if tc.owner {
				u = mustOwner(t, f.mem, "ann@home")
			}
			now := time.Now()
			for _, trusted := range []bool{false, true} {
				if !tc.locked {
					break
				}
				rec := account.FailureCount{
					Name: account.FailureName(f.svc, u.Username), Method: access.MethodPassword, Trusted: trusted,
					Count: account.FailureCap, Locked: true, LockedAt: now.Truncate(time.Millisecond),
				}
				if err := f.mem.PutAuthFailure(t.Context(), rec); err != nil {
					t.Fatalf("PutAuthFailure: %v", err)
				}
			}
			if err := f.mem.SetTemporaryPassword(t.Context(), access.TemporaryPassword{UserID: u.ID, Hash: access.NewHash("temp"), CreatedAt: now, ExpiresAt: now.Add(tc.expires)}); err != nil {
				t.Fatalf("SetTemporaryPassword: %v", err)
			}
			r := tc.rules
			r.Scopes = keyRules().Scopes
			avail, err := f.svc.UsableMethods(t.Context(), f.mem, u.ID, account.MethodState{Rules: r, RPID: f.rp.ID()})
			if err != nil {
				t.Fatalf("UsableMethods = %v", err)
			}
			if avail.HasPassword != tc.want {
				t.Errorf("HasPassword = %t, want %t", avail.HasPassword, tc.want)
			}
		})
	}
}

// TestUsersSecondFactorRows checks the UserMethodsView row facts:
// TOTP enrolment and a live temporary password's expiry.
func TestUsersSecondFactorRows(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	root := mustOwner(t, f.mem, "root@home")
	alice := mustUser(t, f.mem, "alice@home", access.RoleUser)
	bob := mustUser(t, f.mem, "bob@home", access.RoleUser)
	storeTOTP(t, f.mem, alice)
	issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, account.TemporaryPasswordOptions{KeepKeys: true, ResetSecondFactor: true})
	if err != nil {
		t.Fatalf("SetTemporaryPassword = %v", err)
	}
	storeTOTP(t, f.mem, alice)
	now := time.Now()
	if err := f.mem.SetTemporaryPassword(t.Context(), access.TemporaryPassword{UserID: bob.ID, Hash: access.NewHash("old"), CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)}); err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	users, err := f.svc.Users(t.Context(), f.sessionPrincipal(t, root, time.Now()), account.UserFilter{})
	if err != nil {
		t.Fatalf("Users = %v", err)
	}
	byName := map[string]account.ListedUser{}
	for _, l := range users {
		byName[l.User.Username] = l
	}
	if a := byName["alice@home"]; !a.TOTP || !a.TemporaryPasswordExpiresAt.Equal(issued.ExpiresAt) {
		t.Errorf("alice's row = totp %t, temporary password %v; want true, %v", a.TOTP, a.TemporaryPasswordExpiresAt, issued.ExpiresAt)
	}
	if b := byName["bob@home"]; b.TOTP || !b.TemporaryPasswordExpiresAt.IsZero() {
		t.Errorf("bob's row = totp %t, temporary password %v; want false and none for an expired record", b.TOTP, b.TemporaryPasswordExpiresAt)
	}
}
