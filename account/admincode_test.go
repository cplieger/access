package account_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/admincode"
)

// inactiveWarning is an issue's first warning for an account that is
// disabled or waits for approval.
const inactiveWarning = "This account is disabled or waits for approval: this code redeems once the account is enabled with no other change"

// codeForm is the code's display form: six groups of four Crockford
// symbols (crockford.com/base32.html: no I, L, O or U), joined by dashes.
var codeForm = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){5}$`)

// issueFixture is a second-factor fixture whose Rules carry the key
// scopes.
func issueFixture(t *testing.T, r account.Rules, policy account.Policy) *sfFixture {
	t.Helper()
	r.Scopes = keyRules().Scopes
	return newSF(t, r, pwOptions{options: keyOptions(options{}, policy)})
}

// ssoIssueFixture is issueFixture with single sign-on on, which a link
// code's recovery, and so its issue, needs.
func ssoIssueFixture(t *testing.T, r account.Rules) *sfFixture {
	t.Helper()
	r.Scopes = keyRules().Scopes
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	return newSF(t, r, pwOptions{options: keyOptions(options{edit: rig.withOIDC}, nil)})
}

func setMode(t testing.TB, s account.Store, mode account.SSOMode) {
	t.Helper()
	if err := s.SetSSOMode(t.Context(), mode); err != nil {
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

// loaded is what loadUser seeded that a test reads back: the account's row,
// its keys and the invites it seeded.
type loaded struct {
	user    *access.User
	keys    [2]access.Key
	invites []access.OneTimeToken
}

// loadUser seeds name's account, its row edited by edit, with every record
// an issue clears or keeps, and two of each it clears all of: generations
// and an UpdatedAt an issue must change, a TOTP record, a recovery code,
// two passkeys, sessions and keys, a live invite from each key, an expired
// one and a keyless one, and each counted method's failure records in both
// trust contexts (the untrusted password one locked).
func loadUser(t *testing.T, f *sfFixture, name string, edit func(*access.User)) loaded {
	t.Helper()
	u := passwordUser(t, f.mem, f.hasher, name, goodPassword)
	u.Email, u.DisplayName, u.CreatedAt = name+"@example.test", "The "+name, u.CreatedAt.Add(-2*time.Hour)
	u.UpdatedAt, u.RecoveryGeneration, u.DeviceGeneration = u.CreatedAt.Add(time.Hour), 7, 4
	if edit != nil {
		edit(u)
	}
	if err := f.mem.UpdateUser(t.Context(), u); err != nil {
		t.Fatalf("UpdateUser(%s): %v", name, err)
	}
	storeTOTP(t, f.mem, u)
	storeRecoveryCode(t, f.mem, u)
	for i, m := range account.CountedMethods() {
		untrusted := account.FailureCount{Count: 1, Revision: 3 + 10*uint64(i)}
		if m == access.MethodPassword {
			untrusted.Count, untrusted.Locked, untrusted.LockedAt = account.FailureCap, true, time.Now().Truncate(time.Millisecond)
		}
		for _, rec := range []account.FailureCount{untrusted, {Trusted: true, Count: 2, Revision: 5 + 10*uint64(i)}} {
			rec.Name, rec.Method = account.FailureName(f.svc, u.Username), m
			if err := f.mem.PutAuthFailure(t.Context(), rec); err != nil {
				t.Fatalf("PutAuthFailure: %v", err)
			}
		}
	}
	l := loaded{user: u}
	for i := range l.keys {
		addPasskey(t, f.mem, u, f.rp.ID())
		putSession(t, f.mem, liveSession(t, u))
		_, l.keys[i] = f.keyPrincipalFor(t, nil, u, time.Time{}, nil)
	}
	now := time.Now()
	for _, inv := range []struct {
		at    time.Time
		keyID int64
	}{{now, l.keys[0].ID}, {now, l.keys[1].ID}, {now.Add(-2 * time.Hour), l.keys[0].ID}, {now, 0}} {
		l.invites = append(l.invites, putInvite(t, f, inv.keyID, inviteeOf(name), inv.at))
	}
	return l
}

func inviteeOf(name string) string { return name + "-invitee" }

// putInvite stores an invite for invitee issued at at for an hour by the
// key keyID names, or by no key for 0.
func putInvite(t *testing.T, f *sfFixture, keyID int64, invitee string, at time.Time) access.OneTimeToken {
	t.Helper()
	_, invite := access.NewOneTimeToken(access.PurposeInvite, time.Hour, at)
	invite.IssuedByKey, invite.Role, invite.Username = keyID, access.RoleUser, invitee
	if err := f.mem.CreateOneTimeToken(t.Context(), invite); err != nil {
		t.Fatalf("CreateOneTimeToken: %v", err)
	}
	return invite
}

// secondFactorGone reports whether u holds neither a TOTP record nor a
// recovery code.
func secondFactorGone(t testing.TB, s account.Store, u *access.User) bool {
	t.Helper()
	_, totpHeld := totpRecord(t, s, u.ID)
	_, codeHeld, err := s.RecoveryCodeByUserID(t.Context(), u.ID)
	if err != nil {
		t.Fatalf("RecoveryCodeByUserID: %v", err)
	}
	return !totpHeld && !codeHeld
}

func putFailure(t testing.TB, f *sfFixture, u *access.User, m access.Method, locked bool) {
	t.Helper()
	for _, trusted := range []bool{false, true} {
		rec := account.FailureCount{Name: account.FailureName(f.svc, u.Username), Method: m, Trusted: trusted, Count: 1}
		if locked {
			rec.Count, rec.Locked, rec.LockedAt = account.FailureCap, true, time.Now().Truncate(time.Millisecond)
		}
		if err := f.mem.PutAuthFailure(t.Context(), rec); err != nil {
			t.Fatalf("PutAuthFailure: %v", err)
		}
	}
}

func issueCode(t *testing.T, f *sfFixture, u *access.User, in account.AdminCodeOptions) account.IssuedAdminCode {
	t.Helper()
	issued, err := f.svc.IssueAdminCode(t.Context(), socket, u.ID, in)
	if err != nil {
		t.Fatalf("IssueAdminCode(%s, %s) = %v", u.Username, in.Lost, err)
	}
	return issued
}

// pendingSignIn puts a pending sign-in of u in svc's cache and answers
// a check of whether it is still there.
func pendingSignIn(t *testing.T, svc *account.Service, u *access.User) (held func() bool) {
	t.Helper()
	cache := account.PendingOf(svc)
	id, err := cache.Put(account.PurposeSignIn, *u, time.Now())
	if err != nil {
		t.Fatalf("Put(sign-in of %s): %v", u.Username, err)
	}
	return func() bool { return cache.Peek(id, account.PurposeSignIn, time.Now()) }
}

// listedOf is u's row of the admin list, read by root's session.
func listedOf(t *testing.T, f *sfFixture, svc *account.Service, root, u *access.User) account.ListedUser {
	t.Helper()
	rows, err := svc.Users(t.Context(), f.sessionPrincipal(t, root, time.Now()), account.UserFilter{})
	if err != nil {
		t.Fatalf("Users: %v", err)
	}
	i := slices.IndexFunc(rows, func(r account.ListedUser) bool { return r.User.ID == u.ID })
	if i < 0 {
		t.Fatalf("%s is not listed", u.Username)
	}
	return rows[i]
}

// failureKey is a failure record's method and trust context.
type failureKey struct {
	method  access.Method
	trusted bool
}

// holding is what the store holds of one account that an issue writes or
// must keep; its fields are exported so sameRows can read them. Invites
// holds each seeded invite found by its hash, keyed by its ID, so one the
// issue deleted is missing whatever its expiry. A zero field, or a missing
// entry, is no record.
type holding struct {
	User     access.User
	TOTP     access.TOTP
	Code     access.RecoveryCode
	Passkeys []access.PasskeyCredential
	Keys     []access.Key
	Sessions []access.Session
	Invites  map[string]access.OneTimeToken
	Failures map[failureKey]account.FailureCount
}

func heldOf(t *testing.T, f *sfFixture, userID int64, invites ...access.OneTimeToken) holding {
	t.Helper()
	ctx := t.Context()
	h := holding{User: *storedUser(t, f.mem, userID), Invites: map[string]access.OneTimeToken{}, Failures: map[failureKey]account.FailureCount{}}
	if rec, found := totpRecord(t, f.mem, userID); found {
		h.TOTP = rec
	}
	code, found, err := f.mem.RecoveryCodeByUserID(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if found {
		h.Code = code
	}
	passkeys, err := f.mem.PasskeysByUserID(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := f.mem.ListAPIKeysByUserID(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := f.mem.SessionsByUserID(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	h.Passkeys = byID(passkeys, func(c access.PasskeyCredential) string { return string(c.CredentialID) })
	h.Keys = byID(keys, func(k access.Key) int64 { return k.ID })
	h.Sessions = byID(sessions, func(s access.Session) string { return s.ID })
	for _, seeded := range invites {
		tok, held, lookupErr := f.mem.OneTimeTokenByHash(ctx, seeded.Hash)
		if lookupErr != nil {
			t.Fatal(lookupErr)
		}
		if held {
			h.Invites[seeded.ID] = tok
		}
	}
	for _, m := range account.CountedMethods() {
		for _, trusted := range []bool{false, true} {
			if rec, held := failureOf(t, f.mem, f.svc, h.User.Username, m, trusted); held {
				h.Failures[failureKey{m, trusted}] = rec
			}
		}
	}
	return h
}

// byID is rows sorted by id, nil for none, so a held list compares whole.
func byID[T any, K cmp.Ordered](rows []T, id func(T) K) []T {
	if len(rows) == 0 {
		return nil
	}
	return slices.SortedFunc(slices.Values(rows), func(a, b T) int { return cmp.Compare(id(a), id(b)) })
}

// sameRows is reflect.DeepEqual with each time.Time and access.Hash compared
// by its Equal, since a store may hand an instant back in another location
// or without its monotonic reading, and with nil and empty collections
// equal.
func sameRows(a, b any) bool { return sameValue(reflect.ValueOf(a), reflect.ValueOf(b)) }

func sameValue(a, b reflect.Value) bool {
	if x, ok := reflect.TypeAssert[time.Time](a); ok {
		y, _ := reflect.TypeAssert[time.Time](b)
		return x.Equal(y)
	}
	if x, ok := reflect.TypeAssert[access.Hash](a); ok {
		y, _ := reflect.TypeAssert[access.Hash](b)
		return x.Equal(y)
	}
	switch a.Kind() {
	case reflect.Struct:
		for i := range a.NumField() {
			if !sameValue(a.Field(i), b.Field(i)) {
				return false
			}
		}
		return true
	case reflect.Slice, reflect.Array:
		if a.Len() != b.Len() {
			return false
		}
		for i := range a.Len() {
			if !sameValue(a.Index(i), b.Index(i)) {
				return false
			}
		}
		return true
	case reflect.Map:
		if a.Len() != b.Len() {
			return false
		}
		for it := a.MapRange(); it.Next(); {
			if v := b.MapIndex(it.Key()); !v.IsValid() || !sameValue(it.Value(), v) {
				return false
			}
		}
		return true
	case reflect.Pointer:
		if a.IsNil() || b.IsNil() {
			return a.IsNil() == b.IsNil()
		}
		return sameValue(a.Elem(), b.Elem())
	default:
		return a.Equal(b)
	}
}

// TestIssueAdminCodeOutOfBandOnly pins the security standard's rule 6.4:
// an admin session and a manage_users key are refused out_of_band_only
// before any store call for every answer, under an allow-all Policy too,
// and the library policies answer the same for an app that asks them.
func TestIssueAdminCodeOutOfBandOnly(t *testing.T) {
	t.Parallel()
	for _, lost := range []account.Lost{account.LostNothing, account.LostSecondFactor, account.LostEverything} {
		t.Run(string(lost), func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			f := newSF(t, account.Rules{Scopes: keyRules().Scopes}, pwOptions{options: keyOptions(options{store: fs}, allowAll{})})
			root := passwordUser(t, f.mem, f.hasher, "root", goodPassword)
			root.Role, root.Owner = access.RoleAdmin, true
			if err := f.mem.UpdateUser(t.Context(), root); err != nil {
				t.Fatalf("UpdateUser(root): %v", err)
			}
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			for who, p := range map[string]access.Principal{"admin_session": f.sessionPrincipal(t, root, time.Now()), "users_key": f.keyPrincipal(t, root, scopeUsers)} {
				fs.resetRecord()
				_, err := f.svc.IssueAdminCode(t.Context(), account.As(p), alice.ID, account.AdminCodeOptions{Lost: lost})
				if !errors.Is(err, account.ErrPolicyRefused) || reason(err) != account.ReasonOutOfBandOnly {
					t.Errorf("an issue by an %s = %v, want out_of_band_only", who, err)
				}
				if calls := fs.recorded(); len(calls) != 0 {
					t.Errorf("an issue by an %s made %d store calls, first %s; want none", who, len(calls), calls[0].name)
				}
			}
			if _, _, _, ok := account.LiveAdminCode(f.svc, alice.ID); ok {
				t.Error("a refused issue left a code")
			}
			issueCode(t, f, alice, account.AdminCodeOptions{Lost: lost})
		})
	}
	for name, pol := range map[string]account.Policy{"role": account.RolePolicy{}, "single_owner": account.SingleOwnerPolicy{}} {
		admin := &access.User{ID: 1, Username: "root", Role: access.RoleAdmin, Enabled: true, Owner: true}
		target := &access.User{ID: 2, Username: "alice", Role: access.RoleUser, Enabled: true}
		d := account.Decision{Op: account.OpIssueAdminCode, Actor: account.As(access.Principal{User: admin}), Target: target, Users: []access.User{*admin, *target}}
		if err := pol.Authorize(t.Context(), d); reason(err) != account.ReasonOutOfBandOnly {
			t.Errorf("%s policy by an admin = %v, want out_of_band_only", name, err)
		}
	}
}

// TestIssueAdminCodeRefusesBadOptions pins the checks before any read: an
// unknown answer, a negative lifetime and one above 24 hours.
func TestIssueAdminCodeRefusesBadOptions(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	for _, tc := range []struct {
		want error
		in   account.AdminCodeOptions
	}{
		{account.ErrUnknownLost, account.AdminCodeOptions{}},
		{account.ErrUnknownLost, account.AdminCodeOptions{Lost: "Everything"}},
		{account.ErrTTLNegative, account.AdminCodeOptions{Lost: account.LostNothing, TTL: -time.Second}},
		{account.ErrTTLTooLong, account.AdminCodeOptions{Lost: account.LostNothing, TTL: 24*time.Hour + time.Nanosecond}},
	} {
		if _, err := f.svc.IssueAdminCode(t.Context(), socket, alice.ID, tc.in); !errors.Is(err, tc.want) {
			t.Errorf("IssueAdminCode(%+v) = %v, want %v", tc.in, err, tc.want)
		}
	}
	at := f.now()
	f.at.Store(&at)
	if issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing, TTL: 24 * time.Hour}); !issued.ExpiresAt.Equal(at.Add(24 * time.Hour)) {
		t.Errorf("a 24-hour code expires at %v, want %v", issued.ExpiresAt, at.Add(24*time.Hour))
	}
}

// TestAdminCodeClearsByAnswer pins the clearing table (docs/totp.md,
// "Issuing") for each answer on a linked admin, an owner and an account
// disabled while it waits for approval: the account keeps what it held less
// its answer's clearing, its row written at the issue's pinned instant, and
// the other account keeps all it held, its pending sign-in and the invite
// its key issued for the first account's invitee included.
func TestAdminCodeClearsByAnswer(t *testing.T) {
	t.Parallel()
	for _, answer := range []struct {
		in                      account.AdminCodeOptions
		name                    string
		factors, password, keys bool // what the answer clears
	}{
		{name: "nothing", in: account.AdminCodeOptions{Lost: account.LostNothing}},
		{name: "second_factor", in: account.AdminCodeOptions{Lost: account.LostSecondFactor}, factors: true},
		{name: "everything", in: account.AdminCodeOptions{Lost: account.LostEverything}, factors: true, password: true, keys: true},
		{name: "everything_keep_keys", in: account.AdminCodeOptions{Lost: account.LostEverything, KeepKeys: true}, factors: true, password: true},
	} {
		for _, profile := range []struct {
			edit func(*access.User)
			name string
		}{
			{name: "linked_admin", edit: func(u *access.User) {
				u.Role, u.OIDC = access.RoleAdmin, access.OIDCIdentity{Issuer: oidcIssuer, Subject: u.Username}
			}},
			{name: "owner", edit: func(u *access.User) { u.Role, u.Owner = access.RoleAdmin, true }},
			{name: "waiting", edit: func(u *access.User) { u.Enabled, u.WaitingApproval = false, true }},
		} {
			t.Run(answer.name+"_"+profile.name, func(t *testing.T) {
				t.Parallel()
				f := issueFixture(t, account.Rules{}, nil)
				alice, bob := loadUser(t, f, "alice", profile.edit), loadUser(t, f, "bob", nil)
				invites := append(slices.Clone(alice.invites), putInvite(t, f, bob.keys[0].ID, inviteeOf("alice"), time.Now()))
				before, bobBefore := heldOf(t, f, alice.user.ID, invites...), heldOf(t, f, bob.user.ID, bob.invites...)
				for _, h := range []holding{before, bobBefore} {
					if len(h.Passkeys) != 2 || len(h.Sessions) != 2 || len(h.Keys) != 2 || len(h.Failures) != 2*len(account.CountedMethods()) || h.TOTP.UserID == 0 || h.Code.UserID == 0 {
						t.Fatalf("a loaded account holds %+v, want loadUser's records", h)
					}
				}
				if len(before.Invites) != len(invites) || len(bobBefore.Invites) != len(bob.invites) {
					t.Fatalf("the store holds %d and %d of the %d and %d seeded invites", len(before.Invites), len(bobBefore.Invites), len(invites), len(bob.invites))
				}
				pending, bobPending := pendingSignIn(t, f.svc, alice.user), pendingSignIn(t, f.svc, bob.user)
				mark := len(f.events.all())
				at := f.now().Round(0)
				f.at.Store(&at)
				issueCode(t, f, alice.user, answer.in)
				want := before
				want.Invites, want.Failures = maps.Clone(before.Invites), maps.Clone(before.Failures)
				events := []account.EventKind{account.EventAdminCodeIssued}
				if answer.factors {
					want.User.DeviceGeneration, want.User.UpdatedAt = before.User.DeviceGeneration+1, at
					want.TOTP, want.Code, want.Passkeys, want.Sessions = access.TOTP{}, access.RecoveryCode{}, nil, nil
					maps.DeleteFunc(want.Failures, func(k failureKey, _ account.FailureCount) bool { return k.method != access.MethodPassword })
					events = append(events, account.EventPasskeyRemoved, account.EventPasskeyRemoved, account.EventUserSessionsRevoked)
				}
				if answer.password {
					want.User.PasswordHash, want.User.RecoveryGeneration = access.Hash{}, before.User.RecoveryGeneration+1
					clear(want.Failures)
				}
				if answer.keys {
					want.Keys = nil
					maps.DeleteFunc(want.Invites, func(_ string, tok access.OneTimeToken) bool {
						return tok.IssuedByKey == alice.keys[0].ID || tok.IssuedByKey == alice.keys[1].ID
					})
					events = append(events, account.EventKeyRevoked, account.EventKeyRevoked)
				}
				if got := heldOf(t, f, alice.user.ID, invites...); !sameRows(got, want) {
					t.Errorf("after the issue the account holds %+v, want %+v", got, want)
				}
				if got := heldOf(t, f, bob.user.ID, bob.invites...); !sameRows(got, bobBefore) {
					t.Errorf("after alice's issue bob holds %+v, want %+v as before", got, bobBefore)
				}
				if held := pending(); held == answer.factors {
					t.Errorf("the pending sign-in is held %t after the issue, want %t", held, !held)
				}
				if !bobPending() {
					t.Error("alice's issue dropped bob's pending sign-in")
				}
				if got := kinds(f.events.all()[mark:]); !slices.Equal(got, events) {
					t.Errorf("events %v, want %v", got, events)
				}
			})
		}
	}
}

// TestSecondFactorCodeClearsHeldRecords checks second_factor's clearing on
// what the account holds: the TOTP and recovery-code locks go with their
// records while the password's stays, a TOTP record kept dormant by
// DisableTOTP goes like a usable one (TestTOTPUnwired holds TOTP
// unwired), a Policy refusal comes before the existence answer, so a
// refusal never tells an account from none, and a missing user is
// ErrNotFound with no code left.
func TestSecondFactorCodeClearsHeldRecords(t *testing.T) {
	t.Parallel()
	second := account.AdminCodeOptions{Lost: account.LostSecondFactor}
	t.Run("locks", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root")
		l := loadUser(t, f, "alice", nil)
		putFailure(t, f, l.user, access.MethodTOTP, true)
		putFailure(t, f, l.user, access.MethodRecoveryCode, true)
		want := heldOf(t, f, l.user.ID).Failures
		maps.DeleteFunc(want, func(k failureKey, _ account.FailureCount) bool { return k.method != access.MethodPassword })
		issueCode(t, f, l.user, second)
		if got := heldOf(t, f, l.user.ID).Failures; !sameRows(got, want) {
			t.Errorf("failure records after the issue = %+v, want the password's kept as they were and no TOTP or recovery-code lock in either trust context: %+v", got, want)
		}
	})

	t.Run("totp_disabled", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{DisableTOTP: true}, nil)
		mustOwner(t, f.mem, "root")
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeTOTP(t, f.mem, u)
		issueCode(t, f, u, second)
		if _, found := totpRecord(t, f.mem, u.ID); found {
			t.Error("the record DisableTOTP keeps dormant is still stored")
		}
	})
	t.Run("refusal_before_existence", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, refuseAll{})
		held := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeTOTP(t, f.mem, held)
		for name, id := range map[string]int64{"held": held.ID, "missing": 1 << 40} {
			if _, err := f.svc.IssueAdminCode(t.Context(), socket, id, second); reason(err) != "refuse_all" {
				t.Errorf("a refused issue for %s = %v, want refuse_all", name, err)
			}
		}
		if _, found := totpRecord(t, f.mem, held.ID); !found {
			t.Error("a refused issue deleted the TOTP record")
		}
	})
	t.Run("missing_user", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		if _, err := f.svc.IssueAdminCode(t.Context(), socket, 1<<40, second); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("an issue for a missing user = %v, want ErrNotFound", err)
		}
		if _, _, _, ok := account.LiveAdminCode(f.svc, 1<<40); ok {
			t.Error("an issue for a missing user left a code")
		}
	})
}

// TestIssueAdminCodeShowsAccountState pins the output an admin's command
// prints: the code once in its form, its expiry, the HTTPS address, the
// answer, the kind, what was cleared and kept of what the account held,
// and the two warnings, the no-second-factor one following the second step
// the code's password sign-in would ask for, so a TOTP record the rules
// turn off does not hide it, and one that completes that step does.
func TestIssueAdminCodeShowsAccountState(t *testing.T) {
	t.Parallel()
	const origin = "https://accounts.example"
	for _, tc := range []struct {
		rules                   account.Rules
		in                      account.AdminCodeOptions
		name                    string
		cleared, kept, warnings []string
		factor, totp, invite    bool
	}{
		{
			name: "nothing_with_a_factor", in: account.AdminCodeOptions{Lost: account.LostNothing}, factor: true,
			kept: []string{"the password", "the authenticator app", "the passkeys", "the recovery code", "the API keys", "the invites", "the sessions", "the browsers this person used stay known"},
		},
		{
			name: "nothing_password_only", in: account.AdminCodeOptions{Lost: account.LostNothing},
			kept:     []string{"the password", "the API keys", "the sessions", "the browsers this person used stay known"},
			warnings: []string{"This account has no second factor: this code and the password give the account"},
		},
		{
			name: "nothing_usable_totp", in: account.AdminCodeOptions{Lost: account.LostNothing}, totp: true,
			kept: []string{"the password", "the authenticator app", "the API keys", "the sessions", "the browsers this person used stay known"},
		},
		{
			name: "nothing_totp_turned_off", in: account.AdminCodeOptions{Lost: account.LostNothing}, totp: true, rules: account.Rules{DisableTOTP: true},
			kept:     []string{"the password", "the authenticator app", "the API keys", "the sessions", "the browsers this person used stay known"},
			warnings: []string{"This account has no second factor: this code and the password give the account"},
		},
		{
			name: "second_factor", in: account.AdminCodeOptions{Lost: account.LostSecondFactor}, factor: true,
			cleared:  []string{"the authenticator app", "the passkeys", "the recovery code", "every session", "every browser this person used must sign in again"},
			kept:     []string{"the password", "the API keys", "the invites"},
			warnings: []string{"This account has no second factor: this code and the password give the account"},
		},
		{
			name: "everything", in: account.AdminCodeOptions{Lost: account.LostEverything}, factor: true,
			cleared: []string{"the password", "the authenticator app", "the passkeys", "the recovery code", "the API keys", "the invites", "every session", "every browser this person used must sign in again"},
		},
		{
			name: "everything_keep_keys", in: account.AdminCodeOptions{Lost: account.LostEverything, KeepKeys: true}, factor: true,
			cleared:  []string{"the password", "the authenticator app", "the passkeys", "the recovery code", "every session", "every browser this person used must sign in again"},
			kept:     []string{"the API keys", "the invites"},
			warnings: []string{"API keys kept. Never keep them after a compromise."},
		},
		{
			name: "everything_with_an_invite", in: account.AdminCodeOptions{Lost: account.LostEverything}, factor: true, invite: true,
			cleared: []string{"the password", "the authenticator app", "the passkeys", "the recovery code", "the API keys", "the invites", "every session", "every browser this person used must sign in again"},
		},
		{
			name: "everything_keep_keys_with_an_invite", in: account.AdminCodeOptions{Lost: account.LostEverything, KeepKeys: true}, factor: true, invite: true,
			cleared:  []string{"the password", "the authenticator app", "the passkeys", "the recovery code", "every session", "every browser this person used must sign in again"},
			kept:     []string{"the API keys", "the invites"},
			warnings: []string{"API keys kept. Never keep them after a compromise."},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rules := tc.rules
			rules.HTTPSOrigin = origin
			f := issueFixture(t, rules, nil)
			var u *access.User
			if tc.factor {
				u = loadUser(t, f, "alice", nil).user
			} else {
				u = passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
				f.keyPrincipalFor(t, nil, u, time.Time{}, nil)
			}
			var secret []byte
			if tc.totp {
				secret = sealTOTP(t, f.mem, f.sealer, u)
			}
			if tc.invite {
				_, tok := access.NewOneTimeToken(access.PurposeInvite, time.Hour, f.now())
				tok.IssuedByUser, tok.Username = u.ID, "invitee"
				if err := f.mem.CreateOneTimeToken(t.Context(), tok); err != nil {
					t.Fatalf("CreateOneTimeToken: %v", err)
				}
			}
			at := f.now()
			f.at.Store(&at)
			issued := issueCode(t, f, u, tc.in)
			if !codeForm.MatchString(issued.Code.Reveal()) {
				t.Errorf("Code = %q, want six groups of four Crockford symbols", issued.Code.Reveal())
			}
			if !issued.ExpiresAt.Equal(at.Add(time.Hour)) {
				t.Errorf("ExpiresAt %v, want %v: 1 hour by default", issued.ExpiresAt, at.Add(time.Hour))
			}
			if issued.HTTPSOrigin != origin || issued.Lost != tc.in.Lost || issued.Link {
				t.Errorf("HTTPSOrigin %q, Lost %q, Link %t; want %q, %q, a sign-in code", issued.HTTPSOrigin, issued.Lost, issued.Link, origin, tc.in.Lost)
			}
			if !slices.Equal(issued.Cleared, tc.cleared) || !slices.Equal(issued.Kept, tc.kept) || !slices.Equal(issued.Warnings, tc.warnings) {
				t.Errorf("Cleared %q, Kept %q, Warnings %q; want %q, %q, %q", issued.Cleared, issued.Kept, issued.Warnings, tc.cleared, tc.kept, tc.warnings)
			}
			if secret == nil || tc.rules.DisableTOTP {
				return
			}
			out, err := f.step1(t.Context(), clientAt(1), "alice", goodPassword)
			ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
			if in, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeAt(secret, at))); err != nil || in.SignedIn.User == nil {
				t.Errorf("alice's TOTP step = %v; want her signed in by the authenticator app the issue kept", err)
			}
		})
	}
}

// TestIssueRefusesUnredeemableCode: an issue whose code's answer is not
// possible on the row its writes leave, activated, at Rules.HTTPSOrigin, is
// ErrAdminCodeUnredeemable in its own Update, the records heldOf reads left
// as they were, and each code it issues redeems, but a disabled or pending
// account's (a link code too), which carries the warning and misses. The
// rows cover the password sign-in, the set-credential step and rules read
// through tx that the clearing changes. A relink's issue (relink_ rows) is
// judged on the unlinked row, and its refusal unlinks nothing.
func TestIssueRefusesUnredeemableCode(t *testing.T) {
	t.Parallel()
	refusePassword := func(_ context.Context, _ account.Tx, _ *access.User, m access.Method) bool {
		return m != access.MethodPassword
	}
	// totpDecides allows the password only while tx holds u's TOTP record
	// as want says, and never a passkey.
	totpDecides := func(want bool) func(context.Context, account.Tx, *access.User, access.Method) bool {
		return func(ctx context.Context, tx account.Tx, u *access.User, m access.Method) bool {
			_, held, err := tx.TOTPByUserID(ctx, u.ID)
			return m != access.MethodPasskey && (m != access.MethodPassword || err == nil && held == want)
		}
	}
	off := account.Rules{DisablePasswordLogin: true}
	unusable := account.Rules{MethodUsable: refusePassword}
	noMethod := account.Rules{DisablePasswordLogin: true, MethodUsable: refusePasskeys}
	withTOTP, withoutTOTP := account.Rules{MethodUsable: totpDecides(true)}, account.Rules{MethodUsable: totpDecides(false)}
	elsewhere := account.Rules{DisablePasswordLogin: true, HTTPSOrigin: "https://elsewhere.example"}
	noEnrolment := account.Rules{RequireSecondFactor: true, DisableTOTP: true, MethodUsable: refusePasskeys}
	// activeOnly allows a method only for an active account, as the code is
	// judged once its account is activated.
	activeOnly := account.Rules{MethodUsable: func(_ context.Context, _ account.Tx, u *access.User, _ access.Method) bool {
		return u.Enabled && !u.WaitingApproval
	}}
	for _, tc := range []struct {
		rules    account.Rules
		name     string
		lost     account.Lost
		fix      string // the refusal's reason and advice; empty when the code is issued
		password bool
		owner    bool
		disabled bool
		waiting  bool
		link     bool // under SSOOnly, so the code is a link code
	}{
		{name: "nothing_no_password", lost: account.LostNothing, fix: "; answer second_factor or everything ("},
		{name: "nothing_login_off", lost: account.LostNothing, password: true, rules: off, fix: "; answer everything ("},
		{name: "nothing_method_unusable", lost: account.LostNothing, password: true, rules: unusable, fix: "; answer everything ("},
		{name: "second_factor_login_off", lost: account.LostSecondFactor, password: true, rules: off, fix: "; answer everything ("},
		{name: "second_factor_method_unusable", lost: account.LostSecondFactor, password: true, rules: unusable, fix: "; answer everything ("},
		{name: "second_factor_no_password", lost: account.LostSecondFactor, rules: off},
		{name: "everything_login_off", lost: account.LostEverything, password: true, rules: off},
		{name: "everything_method_unusable", lost: account.LostEverything, password: true, rules: unusable},
		{name: "owner_second_factor_login_off", lost: account.LostSecondFactor, password: true, owner: true, rules: off, fix: "; change the rules first ("},
		{name: "owner_everything_login_off", lost: account.LostEverything, password: true, owner: true, rules: off, fix: "; change the rules first ("},
		{name: "owner_everything_method_unusable", lost: account.LostEverything, password: true, owner: true, rules: unusable, fix: "; change the rules first ("},
		{name: "owner_nothing_no_password", lost: account.LostNothing, owner: true, fix: "; answer second_factor or everything ("},
		{name: "everything_no_method", lost: account.LostEverything, password: true, rules: noMethod, fix: ": the rules leave the set-credential step it opens no method; change the rules first ("},
		{name: "second_factor_no_password_no_method", lost: account.LostSecondFactor, rules: noMethod, fix: ": the rules leave the set-credential step it opens no method; change the rules first ("},
		{name: "everything_passkey_elsewhere", lost: account.LostEverything, password: true, rules: elsewhere, fix: ": the rules leave the set-credential step it opens no method; change the rules first ("},
		{name: "second_factor_no_enrolment", lost: account.LostSecondFactor, rules: noEnrolment, fix: ": the rules leave the set-credential step it opens no method; change the rules first ("},
		{name: "nothing_no_second_step", lost: account.LostNothing, password: true, rules: noEnrolment, fix: ": the sign-in it opens leaves no second factor to give or enrol; change the rules first ("},
		{name: "second_factor_no_second_step", lost: account.LostSecondFactor, password: true, rules: noEnrolment, fix: ": the sign-in it opens leaves no second factor to give or enrol; change the rules first ("},
		{name: "disabled", lost: account.LostEverything, password: true, disabled: true},
		{name: "registration_pending", lost: account.LostSecondFactor, password: true, disabled: true, waiting: true},
		{name: "link_disabled", lost: account.LostNothing, link: true, disabled: true},
		{name: "pending_judged_activated", lost: account.LostNothing, password: true, disabled: true, waiting: true, rules: activeOnly},
		{name: "owner_disabled_passkey_only", lost: account.LostEverything, password: true, owner: true, disabled: true, rules: off, fix: "; change the rules first ("},
		{name: "everything_judged_cleared", lost: account.LostEverything, password: true, rules: withTOTP, fix: ": the rules leave the set-credential step it opens no method; answer nothing ("},
		{name: "second_factor_judged_cleared", lost: account.LostSecondFactor, password: true, rules: withTOTP, fix: ": the rules refuse this account a password sign-in; answer nothing ("},
		{name: "nothing_judged_held", lost: account.LostNothing, password: true, rules: withTOTP},
		{name: "nothing_refused_held", lost: account.LostNothing, password: true, rules: withoutTOTP, fix: ": the rules refuse this account a password sign-in; answer second_factor or everything ("},
		{name: "second_factor_issued_cleared", lost: account.LostSecondFactor, password: true, rules: withoutTOTP},
	} {
		for _, relink := range []bool{false, true} {
			name := tc.name
			if relink {
				name = "relink_" + name
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var f *sfFixture
				if tc.link {
					f = ssoIssueFixture(t, tc.rules)
				} else {
					f = issueFixture(t, tc.rules, nil)
				}
				var u *access.User
				if tc.password {
					u = passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
				} else {
					u = mustUser(t, f.mem, "alice", access.RoleUser)
				}
				if tc.owner {
					u.Role, u.Owner = access.RoleAdmin, true
				}
				u.Enabled, u.WaitingApproval = !tc.disabled, tc.waiting
				if err := f.mem.UpdateUser(t.Context(), u); err != nil {
					t.Fatalf("UpdateUser = %v", err)
				}
				storeTOTP(t, f.mem, u)
				mode := account.SSOForLinked
				if tc.link {
					mode = account.SSOOnly
				}
				issue, untouched := f.svc.IssueAdminCode, "(nothing was cleared)"
				if relink || tc.link {
					setMode(t, f.mem, mode)
				}
				if relink {
					linkIdentity(t, f.mem, storedUser(t, f.mem, u.ID), access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-old"})
					issue, untouched = f.svc.AdminRelinkOIDC, "(nothing was cleared or unlinked)"
				}
				live := putSession(t, f.mem, liveSession(t, u))
				before, link := heldOf(t, f, u.ID), storedUser(t, f.mem, u.ID).OIDC
				mark := len(f.events.all())
				issued, err := issue(t.Context(), socket, u.ID, account.AdminCodeOptions{Lost: tc.lost})
				if tc.fix == "" {
					if err != nil {
						t.Fatalf("the issue = %v, want the code issued", err)
					}
					if !tc.disabled {
						redeemCode(t, f, clientAt(1), issued.Code)
						return
					}
					if len(issued.Warnings) == 0 || issued.Warnings[0] != inactiveWarning {
						t.Errorf("Warnings %q, want the inactive account's first", issued.Warnings)
					}
					if _, err = f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code); !tc.link {
						requireMiss(t, err, "the code of an inactive account")
					}
					return
				}
				if !errors.Is(err, account.ErrAdminCodeUnredeemable) {
					t.Fatalf("the issue = %v, want ErrAdminCodeUnredeemable", err)
				}
				if !strings.Contains(err.Error(), tc.fix) || !strings.HasSuffix(err.Error(), untouched) {
					t.Errorf("the refusal reads %q, want it to hold %q and end %q", err, tc.fix, untouched)
				}
				if after := heldOf(t, f, u.ID); !sameRows(after, before) {
					t.Errorf("a refused issue left %+v, want %+v", after, before)
				}
				if got := storedUser(t, f.mem, u.ID).OIDC; got != link {
					t.Errorf("a refused issue left the link %+v, want %+v", got, link)
				}
				if s := sessionsOf(t, f.mem, u.ID); len(s) != 1 || s[0].ID != live.ID {
					t.Errorf("sessions = %+v after a refused issue, want the live one kept", s)
				}
				if n := len(f.events.all()) - mark; n != 0 {
					t.Errorf("a refused issue emitted %d events, want none", n)
				}
				if _, _, _, ok := account.LiveAdminCode(f.svc, u.ID); ok {
					t.Error("a refused issue left a code")
				}
			})
		}
	}
}

// TestIssueRefusalOnTheKeptRun: the store re-runs a second_factor issue's
// Update, its first run passing and the kept run refusing; the refusal
// keeps the older code, the stored records, the journal and the pending
// sign-in as they were.
func TestIssueRefusalOnTheKeptRun(t *testing.T) {
	t.Parallel()
	var refuse atomic.Bool
	fs := newFaultStore()
	r := account.Rules{Scopes: keyRules().Scopes, MethodUsable: func(_ context.Context, _ account.Tx, _ *access.User, m access.Method) bool {
		return m != access.MethodPassword || !refuse.Load()
	}}
	f := newSF(t, r, pwOptions{options: keyOptions(options{store: fs}, nil)})
	l := loadUser(t, f, "alice", nil)
	u := l.user
	older := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
	digest, _, _, _ := account.LiveAdminCode(f.svc, u.ID)
	pending := pendingSignIn(t, f.svc, u)
	before, journal, mark := heldOf(t, f, u.ID, l.invites...), logOf(t, f.mem), len(f.events.all())
	if before.TOTP == (access.TOTP{}) || len(before.Sessions) == 0 || len(before.Passkeys) == 0 {
		t.Fatalf("the loaded account holds %+v, want a second factor, a passkey and a session for the issue to clear", before)
	}
	fs.onReRun(func() { refuse.Store(true) })
	fs.reRun(true)
	_, err := f.svc.IssueAdminCode(t.Context(), socket, u.ID, account.AdminCodeOptions{Lost: account.LostSecondFactor})
	fs.reRun(false)
	if !errors.Is(err, account.ErrAdminCodeUnredeemable) {
		t.Fatalf("the issue whose kept run refuses = %v, want ErrAdminCodeUnredeemable", err)
	}
	if !refuse.Load() {
		t.Fatal("the store ran the issue's Update once, want a re-run")
	}
	if d, _, _, ok := account.LiveAdminCode(f.svc, u.ID); !ok || d != digest {
		t.Errorf("the live code after the refusal = %x (live %t), want the older code %x", d, ok, digest)
	}
	if after := heldOf(t, f, u.ID, l.invites...); !sameRows(after, before) {
		t.Errorf("a refused issue left %+v, want %+v", after, before)
	}
	if got := logOf(t, f.mem); !reflect.DeepEqual(got, journal) {
		t.Errorf("the journal after a refused issue holds %d entries, want the %d before it unchanged", len(got), len(journal))
	}
	if !pending() {
		t.Error("a refused issue dropped the pending sign-in")
	}
	if n := len(f.events.all()) - mark; n != 0 {
		t.Errorf("a refused issue emitted %d events, want none", n)
	}
	refuse.Store(false)
	redeemCode(t, f, clientAt(1), older.Code)
}

// TestAdminCodeDormantFollowsTheTable pins the link code: an
// account SSOOnly keeps dormant clears by its answer, and its code is a
// link code, issued also with no password held or password sign-in off.
func TestAdminCodeDormantFollowsTheTable(t *testing.T) {
	t.Parallel()
	t.Run("second_factor_clears", func(t *testing.T) {
		t.Parallel()
		f := ssoIssueFixture(t, account.Rules{})
		mustOwner(t, f.mem, "root")
		l := loadUser(t, f, "alice", nil)
		setMode(t, f.mem, account.SSOOnly)
		issued := issueCode(t, f, l.user, account.AdminCodeOptions{Lost: account.LostSecondFactor})
		if !issued.Link || len(issued.Warnings) != 0 {
			t.Errorf("Link %t, Warnings %q; want a link code with no warning", issued.Link, issued.Warnings)
		}
		if got := heldOf(t, f, l.user.ID); got.TOTP != (access.TOTP{}) || len(got.Passkeys) != 0 || !got.Code.Hash.IsZero() || got.User.PasswordHash.IsZero() {
			t.Errorf("the dormant account holds %+v after second_factor, want its factors gone and its password kept", got)
		}
		if _, _, link, ok := account.LiveAdminCode(f.svc, l.user.ID); !ok || !link {
			t.Errorf("the table holds a link code %t, %t; want one", link, ok)
		}
	})
	for _, tc := range []struct {
		rules    account.Rules
		name     string
		lost     account.Lost
		password bool
	}{
		{name: "nothing_login_off", lost: account.LostNothing, password: true, rules: account.Rules{DisablePasswordLogin: true}},
		{name: "nothing_no_password", lost: account.LostNothing},
		{name: "second_factor_login_off", lost: account.LostSecondFactor, password: true, rules: account.Rules{DisablePasswordLogin: true}},
		{name: "second_factor_no_password", lost: account.LostSecondFactor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := ssoIssueFixture(t, tc.rules)
			mustOwner(t, f.mem, "root")
			u := mustUser(t, f.mem, "alice", access.RoleUser)
			if tc.password {
				u = storedUser(t, f.mem, u.ID)
				hash, err := f.hasher.Hash(t.Context(), goodPassword)
				if err != nil {
					t.Fatal(err)
				}
				u.PasswordHash = hash
				if err := f.mem.UpdateUser(t.Context(), u); err != nil {
					t.Fatal(err)
				}
			}
			setMode(t, f.mem, account.SSOOnly)
			if issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: tc.lost}); !issued.Link {
				t.Error("the dormant account's code is a sign-in code, want a link code")
			}
		})
	}
}

// TestAdminCodeLinkedDormantRefused pins ErrSSOLinked: an account the
// stored mode keeps dormant and that holds a link is refused for every
// answer, with nothing written; its admin relinks it.
func TestAdminCodeLinkedDormantRefused(t *testing.T) {
	t.Parallel()
	for _, mode := range []account.SSOMode{account.SSOForLinked, account.SSOOnly} {
		t.Run(string(mode.Name()), func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, account.Rules{}, nil)
			mustOwner(t, f.mem, "root")
			l := loadUser(t, f, "alice", nil)
			linkIdentity(t, f.mem, l.user, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice"})
			setMode(t, f.mem, mode)
			before := heldOf(t, f, l.user.ID, l.invites...)
			for _, lost := range []account.Lost{account.LostNothing, account.LostSecondFactor, account.LostEverything} {
				if _, err := f.svc.IssueAdminCode(t.Context(), socket, l.user.ID, account.AdminCodeOptions{Lost: lost}); !errors.Is(err, account.ErrSSOLinked) {
					t.Errorf("%s for a linked dormant account = %v, want ErrSSOLinked", lost, err)
				}
			}
			if after := heldOf(t, f, l.user.ID, l.invites...); !sameRows(after, before) {
				t.Errorf("the refusals left %+v, want %+v", after, before)
			}
		})
	}
}

// TestAdminCodeKeptAsDigestInMemory pins where a code lives: the table
// keeps only its SHA-256 digest (NIST SP 800-63B-4 §3.1.2: an approved
// hash of a look-up secret of 112 bits), which Parse derives from the
// shown code, and no event or log entry carries the code or its digest.
func TestAdminCodeKeptAsDigestInMemory(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
	want, ok := admincode.Parse(issued.Code.Reveal())
	got, lost, link, live := account.LiveAdminCode(f.svc, u.ID)
	if !ok || !live || got != want || lost != account.LostNothing || link {
		t.Fatalf("the table holds %x (%s, link %t, live %t), want the shown code's digest %x", got, lost, link, live, want)
	}
	entries, err := f.mem.ListLog(t.Context(), account.LogRange{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	trail := fmt.Sprintf("%+v %+v", f.events.all(), entries)
	canonical := strings.ReplaceAll(issued.Code.Reveal(), "-", "")
	for _, secret := range []string{issued.Code.Reveal(), canonical, hex.EncodeToString(want[:])} {
		if strings.Contains(trail, secret) {
			t.Errorf("an event or log entry carries %q", secret)
		}
	}
	if i := slices.IndexFunc(entries, func(e account.LogEntry) bool { return e.Event.Kind == account.EventAdminCodeIssued }); i < 0 || entries[i].Detail != "nothing" {
		t.Errorf("the log holds no admin_code_issued entry with the answer as its Detail: %+v", entries)
	}
}

// TestAdminCodeRestartVoids pins the table's memory: a Service started
// over the same store holds no code, and what the issue cleared stays
// cleared.
func TestAdminCodeRestartVoids(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	root := mustOwner(t, f.mem, "root")
	l := loadUser(t, f, "alice", nil)
	issueCode(t, f, l.user, account.AdminCodeOptions{Lost: account.LostSecondFactor})
	if listedOf(t, f, f.svc, root, l.user).AdminCode == nil {
		t.Fatal("the issuing Service lists no code")
	}
	again, err := restart(t, f.fixture)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if row := listedOf(t, f, again, root, l.user); row.AdminCode != nil || row.TOTP {
		t.Errorf("after a restart the row lists code %+v and TOTP %t, want neither", row.AdminCode, row.TOTP)
	}
}

// TestAdminCodeIndexBounded pins the table's bound: past 1,024 places an
// issue is ErrAdminCodesFull and clears nothing, a user who holds a place
// issues again, and an expired code gives its place back.
func TestAdminCodeIndexBounded(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	users := make([]*access.User, 1024)
	for i := range users {
		users[i] = mustUser(t, f.mem, fmt.Sprintf("user%04d", i), access.RoleUser)
		if i == 0 {
			issueCode(t, f, users[i], account.AdminCodeOptions{Lost: account.LostEverything, TTL: time.Minute})
			continue
		}
		issueCode(t, f, users[i], account.AdminCodeOptions{Lost: account.LostEverything})
	}
	l := loadUser(t, f, "alice", nil)
	before := heldOf(t, f, l.user.ID, l.invites...)
	mark := len(f.events.all())
	if _, err := f.svc.IssueAdminCode(t.Context(), socket, l.user.ID, account.AdminCodeOptions{Lost: account.LostEverything}); !errors.Is(err, account.ErrAdminCodesFull) {
		t.Fatalf("the 1,025th issue = %v, want ErrAdminCodesFull", err)
	}
	if after := heldOf(t, f, l.user.ID, l.invites...); !sameRows(after, before) || len(f.events.all()) != mark {
		t.Errorf("the refused issue left %+v and %d events, want %+v and none", after, len(f.events.all())-mark, before)
	}
	issueCode(t, f, users[1], account.AdminCodeOptions{Lost: account.LostEverything})
	later := f.now().Add(2 * time.Minute)
	f.at.Store(&later)
	issueCode(t, f, l.user, account.AdminCodeOptions{Lost: account.LostEverything})
	if _, _, _, ok := account.LiveAdminCode(f.svc, users[0].ID); ok {
		t.Error("the expired code is still live")
	}
}

// TestAdminCodeIssueSettlesTheTable pins storage rules 5 and 10 at an
// issue. A write that never staged (a failed write or append, a panicking
// callback, an Update ended before its callback) keeps the user's older
// code and pending sign-ins; one staged before its Update erred or
// panicked, published or not, leaves no code, so the older one misses, and
// drops the pending sign-ins. None sends an event. An issue whose wait for
// the user's lock ends answers its context's error and leaves the table to
// the issue holding the lock.
func TestAdminCodeIssueSettlesTheTable(t *testing.T) {
	t.Parallel()
	opts := account.AdminCodeOptions{Lost: account.LostSecondFactor}
	for _, tc := range []struct {
		arm       func(fs *faultStore, cancel context.CancelFunc)
		want      error
		name      string
		keepOlder bool
		panics    bool
	}{
		{name: "rolled_back", arm: func(fs *faultStore, _ context.CancelFunc) { fs.failCall("DeleteTOTP") }, want: errFault, keepOlder: true},
		{name: "callback_panicked", arm: func(fs *faultStore, _ context.CancelFunc) { fs.panicWrite(1) }, keepOlder: true, panics: true},
		{name: "append_failed", arm: func(fs *faultStore, _ context.CancelFunc) { fs.failCall("AppendLog") }, want: errFault, keepOlder: true},
		{name: "ended_before_the_callback", arm: func(fs *faultStore, cancel context.CancelFunc) {
			fs.honourCtx.Store(true)
			fs.onUpdate(func(context.Context, int) { cancel() })
		}, want: context.Canceled, keepOlder: true},
		{name: "published_then_erred", arm: func(fs *faultStore, _ context.CancelFunc) { fs.failAfterApplyOf("DeleteTOTP") }, want: errFault},
		{name: "staged_then_panicked", arm: func(fs *faultStore, _ context.CancelFunc) { fs.panicOnceStaged() }, panics: true},
		{name: "published_then_panicked", arm: func(fs *faultStore, _ context.CancelFunc) { fs.panicAfterApply() }, panics: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			older := issueCode(t, f, u, opts)
			pending := pendingSignIn(t, f.svc, u)
			mark := len(f.events.all())
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tc.arm(fs, cancel)
			issue := func() error {
				_, err := f.svc.IssueAdminCode(ctx, socket, u.ID, opts)
				return err
			}
			if tc.panics {
				mustPanicInjected(t, func() { _ = issue() })
			} else if err := issue(); !errors.Is(err, tc.want) {
				t.Fatalf("the faulted issue = %v, want %v", err, tc.want)
			}
			digest, _, _, ok := account.LiveAdminCode(f.svc, u.ID)
			if want, _ := admincode.Parse(older.Code.Reveal()); ok != tc.keepOlder || ok && digest != want {
				t.Errorf("after the faulted issue the table holds %x (%t), want the older code kept %t", digest, ok, tc.keepOlder)
			}
			if held := pending(); held != tc.keepOlder {
				t.Errorf("after the faulted issue the pending sign-in is held %t, want %t", held, tc.keepOlder)
			}
			if n := len(f.events.all()) - mark; n != 0 {
				t.Errorf("the faulted issue sent %d events, want none", n)
			}
			if tc.keepOlder {
				return
			}
			if _, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), older.Code); !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("the older code's redemption after the faulted issue = %v, want access.ErrTokenInvalid", err)
			}
		})
	}
	t.Run("waiter_ended", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		var waits atomic.Int64
		waiting := make(chan struct{})
		o := keyOptions(options{store: fs}, nil)
		o.hooks = account.Hooks{CodeLockWait: func(context.Context, int64) {
			if waits.Add(1) == 3 { // the older issue's, the holder's, then the waiter's
				close(waiting)
			}
		}}
		f := newSF(t, account.Rules{}, pwOptions{options: o})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		issueCode(t, f, u, opts)
		entered, release := fs.holdUpdate()
		t.Cleanup(release)
		held := make(chan account.IssuedAdminCode, 1)
		go func() {
			out, err := f.svc.IssueAdminCode(t.Context(), socket, u.ID, opts)
			if err != nil {
				t.Errorf("the issue that holds the lock = %v", err)
			}
			held <- out
		}()
		awaitSignal(t, entered, "the holding issue's write")
		ctx, cancel := context.WithCancel(t.Context())
		waited := make(chan error, 1)
		go func() {
			_, err := f.svc.IssueAdminCode(ctx, socket, u.ID, opts)
			waited <- err
		}()
		awaitSignal(t, waiting, "the second issue's wait for alice's lock")
		cancel()
		select {
		case err := <-waited:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("the issue whose wait ended = %v, want context.Canceled", err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("the issue whose wait ended is still waiting")
		}
		release()
		holder := <-held
		digest, _, _, ok := account.LiveAdminCode(f.svc, u.ID)
		if want, _ := admincode.Parse(holder.Code.Reveal()); !ok || digest != want {
			t.Errorf("after the ended wait the table holds %x (%t), want the holding issue's code", digest, ok)
		}
	})
}

// TestAdminCodeIssuePanicSettles pins an issue whose write panics, which
// leaves no write visible (storage rule 5): the user's lock is released, so
// the next issue commits, and the older code keeps its place, which a full
// table takes back once that code expires.
func TestAdminCodeIssuePanicSettles(t *testing.T) {
	t.Parallel()
	panicked := func(t *testing.T, f *sfFixture, fs *faultStore, u *access.User) {
		t.Helper()
		fs.panicWrite(1)
		mustPanicInjected(t, func() {
			_, _ = f.svc.IssueAdminCode(t.Context(), socket, u.ID, account.AdminCodeOptions{Lost: account.LostSecondFactor})
		})
	}
	t.Run("lock_released", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		older := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
		panicked(t, f, fs, u)
		want, _ := admincode.Parse(older.Code.Reveal())
		if digest, _, _, ok := account.LiveAdminCode(f.svc, u.ID); !ok || digest != want {
			t.Errorf("after the panicked issue the table holds %x (%t), want the older code", digest, ok)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		if _, err := f.svc.IssueAdminCode(ctx, socket, u.ID, account.AdminCodeOptions{Lost: account.LostNothing}); err != nil {
			t.Errorf("the next issue = %v, want it committed", err)
		}
	})
	t.Run("place_given_back", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
		users := make([]*access.User, 1024)
		for i := range users {
			users[i] = mustUser(t, f.mem, fmt.Sprintf("user%04d", i), access.RoleUser)
			ttl := time.Duration(0)
			if i == 0 {
				ttl = time.Minute
			}
			issueCode(t, f, users[i], account.AdminCodeOptions{Lost: account.LostEverything, TTL: ttl})
		}
		panicked(t, f, fs, users[0])
		if _, _, _, ok := account.LiveAdminCode(f.svc, users[0].ID); !ok {
			t.Fatal("after the panicked issue its user's older code is gone, want it kept in its place")
		}
		later := f.now().Add(2 * time.Minute)
		f.at.Store(&later)
		issueCode(t, f, mustUser(t, f.mem, "newcomer", access.RoleUser), account.AdminCodeOptions{Lost: account.LostEverything})
	})
}

// TestAdminCodeIssueDispatchesUnlocked pins the per-user lock's order: an
// OnEvent hook that issues a code for the same user runs after the lock is
// released, so it neither deadlocks nor waits.
func TestAdminCodeIssueDispatchesUnlocked(t *testing.T) {
	t.Parallel()
	var (
		f     *sfFixture
		inner atomic.Pointer[error]
		ran   atomic.Bool
	)
	f = newSF(t, account.Rules{}, pwOptions{edit: func(c *account.Config) {
		c.OnEvent = func(ev account.Event) {
			if ev.Kind != account.EventAdminCodeIssued || !ran.CompareAndSwap(false, true) {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := f.svc.IssueAdminCode(ctx, socket, ev.UserID, account.AdminCodeOptions{Lost: account.LostNothing})
			inner.Store(&err)
		}
	}})
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
	if err := inner.Load(); err == nil || *err != nil {
		t.Errorf("the hook's issue for the same user = %v, want it to run", err)
	}
}

// TestListedUserLocksAndCode pins the admin list's two fields: the user's
// locks in each trust context, and the live code's answer and expiry read
// through the redemption's kind check, so a mode change that makes a
// sign-in code a link code's account lists none, as an expired code does.
func TestListedUserLocksAndCode(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	root := mustOwner(t, f.mem, "root")
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	lockPassword(t, f.mem, f.svc, u, false)
	if row := listedOf(t, f, f.svc, root, u); row.AdminCode != nil || !reflect.DeepEqual(row.Locks, []account.MethodLock{{Method: access.MethodPassword, Untrusted: true}}) {
		t.Errorf("before an issue: code %+v, locks %+v; want none and the untrusted password lock", row.AdminCode, row.Locks)
	}
	issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostSecondFactor})
	row := listedOf(t, f, f.svc, root, u)
	if row.AdminCode == nil || *row.AdminCode != (account.AdminCodeState{Lost: account.LostSecondFactor, ExpiresAt: issued.ExpiresAt}) {
		t.Errorf("listed code %+v, want second_factor until %v", row.AdminCode, issued.ExpiresAt)
	}
	if len(row.Locks) != 1 {
		t.Errorf("listed locks %+v, want the password lock second_factor keeps", row.Locks)
	}
	setMode(t, f.mem, account.SSOOnly)
	if row := listedOf(t, f, f.svc, root, u); row.AdminCode != nil {
		t.Errorf("a sign-in code on an account SSOOnly keeps dormant lists %+v, want none", row.AdminCode)
	}
	setMode(t, f.mem, account.SSOAlongside)
	later := issued.ExpiresAt
	f.at.Store(&later)
	if row := listedOf(t, f, f.svc, root, u); row.AdminCode != nil {
		t.Errorf("an expired code lists %+v, want none", row.AdminCode)
	}
}

// TestListedCodeOfInactiveAccount pins the admin list's reading of an
// inactive account's code on the account as activated: the list shows the
// code whose answer is possible once the account is enabled with no other
// change, and none while the rules leave its answer impossible.
func TestListedCodeOfInactiveAccount(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	root := mustOwner(t, f.mem, "root")
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	admin := f.sessionPrincipal(t, root, time.Now())
	off, on := false, true
	if _, err := f.svc.UpdateUser(t.Context(), admin, u.ID, account.UserChange{Enabled: &off}); err != nil {
		t.Fatalf("the disable = %v", err)
	}
	issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
	want := account.AdminCodeState{Lost: account.LostNothing, ExpiresAt: issued.ExpiresAt}
	if row := listedOf(t, f, f.svc, root, u); row.AdminCode == nil || *row.AdminCode != want {
		t.Errorf("the disabled account lists %+v, want %+v", row.AdminCode, want)
	}
	f.set(account.Rules{Scopes: keyRules().Scopes, DisablePasswordLogin: true})
	if row := listedOf(t, f, f.svc, root, u); row.AdminCode != nil {
		t.Errorf("a sign-in code whose password the rules refuse lists %+v, want none", row.AdminCode)
	}
	f.set(account.Rules{Scopes: keyRules().Scopes})
	if _, err := f.svc.UpdateUser(t.Context(), admin, u.ID, account.UserChange{Enabled: &on}); err != nil {
		t.Fatalf("the enable = %v", err)
	}
	if row := listedOf(t, f, f.svc, root, u); row.AdminCode == nil || *row.AdminCode != want {
		t.Errorf("after the enable the account lists %+v, want %+v", row.AdminCode, want)
	}
	redeemCode(t, f, clientAt(1), issued.Code)
}

// TestListedCodeAtItsPrintedPage pins the admin list's passkey offer at the
// page the issue printed the code for: a passkey-only code issued for
// Rules.HTTPSOrigin still lists after a reload moves HTTPSOrigin to an
// address the relying party refuses, and redeems at the printed page.
func TestListedCodeAtItsPrintedPage(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{HTTPSOrigin: "https://" + rpID, DisablePasswordLogin: true}, nil)
	root := mustOwner(t, f.mem, "root")
	u := passwordless(t, f, "grace")
	issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostEverything})
	f.set(account.Rules{Scopes: keyRules().Scopes, HTTPSOrigin: rejectedOrigin(t).String(), DisablePasswordLogin: true})
	if row := listedOf(t, f, f.svc, root, u); row.AdminCode == nil {
		t.Error("after the reload the list hides the code its printed page still serves")
	}
	out := redeemCode(t, f, clientAt(1), issued.Code)
	if out.Pending == nil || !slices.Equal(out.Pending.Methods, []access.Method{access.MethodPasskey}) {
		t.Errorf("the redemption at the printed page = %+v, want the passkey step", out.Pending)
	}
}

// TestOwnerAdminCodeKeepsBreakGlass pins the break-glass rule: a
// live second_factor or everything code is an owner's break-glass path, a
// nothing code is not, and an expired one is no longer. A second_factor
// code whose sign-in can enrol only a passkey, which the break-glass
// address cannot take, is no path either.
func TestOwnerAdminCodeKeepsBreakGlass(t *testing.T) {
	t.Parallel()
	enrolsTOTP := account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}
	enrolsPasskey := account.Rules{RequireSecondFactor: true, DisableTOTP: true, HTTPSOrigin: "https://" + rpID}
	for _, tc := range []struct {
		rules account.Rules
		name  string
		lost  account.Lost
		path  bool
	}{
		{enrolsTOTP, "nothing", account.LostNothing, false},
		{enrolsTOTP, "second_factor", account.LostSecondFactor, true},
		{enrolsTOTP, "everything", account.LostEverything, true},
		{enrolsPasskey, "second_factor_enrols_a_passkey", account.LostSecondFactor, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, tc.rules, nil)
			root := passwordUser(t, f.mem, f.hasher, "root", goodPassword)
			root.Role, root.Owner = access.RoleAdmin, true
			if err := f.mem.UpdateUser(t.Context(), root); err != nil {
				t.Fatal(err)
			}
			lacking := func() bool {
				ids, err := f.svc.BreakGlass(t.Context(), f.mem)
				if err != nil {
					t.Fatalf("BreakGlass: %v", err)
				}
				return slices.Contains(ids, root.ID)
			}
			if !lacking() {
				t.Fatal("an owner with a password and no factor under RequireSecondFactor holds the path, want it lacking")
			}
			issued := issueCode(t, f, root, account.AdminCodeOptions{Lost: tc.lost})
			if lacking() == tc.path {
				t.Errorf("after a %s code the owner lacks the path %t, want %t", tc.lost, !tc.path, !tc.path)
			}
			later := issued.ExpiresAt
			f.at.Store(&later)
			if !lacking() {
				t.Error("after the code expired the owner holds the path, want it lacking")
			}
		})
	}
}

// oldBrowserGuess is where a wrong password from alice's browser counts
// after an issue of lost: true for the trusted context its cookie earned.
func oldBrowserGuess(t *testing.T, lost account.Lost) (trusted bool) {
	t.Helper()
	f := issueFixture(t, account.Rules{}, nil)
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	c := clientAt(1)
	c.Device = f.deviceCookie(t, clientAt(1), "alice", goodPassword)
	issueCode(t, f, u, account.AdminCodeOptions{Lost: lost})
	if lost == account.LostEverything {
		u = storedUser(t, f.mem, u.ID)
		hash, err := f.hasher.Hash(t.Context(), goodPassword)
		if err != nil {
			t.Fatal(err)
		}
		u.PasswordHash = hash
		if err := f.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.login(t.Context(), c, "alice", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("a wrong password = %v, want ErrInvalidCredentials", err)
	}
	inTrusted, _ := failureOf(t, f.mem, f.svc, "alice", access.MethodPassword, true)
	inUntrusted, _ := failureOf(t, f.mem, f.svc, "alice", access.MethodPassword, false)
	if inTrusted.Count+inUntrusted.Count != 1 {
		t.Fatalf("trusted count %d, untrusted %d; want one failure", inTrusted.Count, inUntrusted.Count)
	}
	return inTrusted.Count == 1
}

// TestSecondFactorCodeForgetsOldBrowsers pins the raised device generation:
// after a second_factor code a browser the person used counts as a new
// device.
func TestSecondFactorCodeForgetsOldBrowsers(t *testing.T) {
	t.Parallel()
	if oldBrowserGuess(t, account.LostSecondFactor) {
		t.Error("the old browser's guess counted in its trusted context after second_factor")
	}
}

// TestEverythingCodeEndsOldBrowserTrust pins the raised device generation for
// everything: the old browser stays a new device under the next password.
func TestEverythingCodeEndsOldBrowserTrust(t *testing.T) {
	t.Parallel()
	if oldBrowserGuess(t, account.LostEverything) {
		t.Error("the old browser's guess counted in its trusted context after everything")
	}
}

// TestNothingCodeKeepsKnownBrowsers pins the kept device generation: a
// nothing code raises no generation, so a known browser stays known.
func TestNothingCodeKeepsKnownBrowsers(t *testing.T) {
	t.Parallel()
	if !oldBrowserGuess(t, account.LostNothing) {
		t.Error("the known browser's guess counted untrusted after nothing")
	}
}

// TestOldBrowserCannotEnrolAfterSecondFactorCode pins the raised device
// generation under Rules.RequireSecondFactor: after a second_factor code the
// browser the person used before is refused the first factor's enrolment.
func TestOldBrowserCannotEnrolAfterSecondFactorCode(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	c := clientAt(2)
	c.Device = f.deviceCookie(t, clientAt(1), "alice", goodPassword)
	f.set(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin})
	out, err := f.step1(t.Context(), c, "alice", goodPassword)
	pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
	issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostSecondFactor})
	if out, err = f.step1(t.Context(), c, "alice", goodPassword); !errors.Is(err, account.ErrEnrolNeedsKnownDevice) {
		t.Errorf("the old browser after a second_factor code = %+v, %v; want ErrEnrolNeedsKnownDevice", out.Pending, err)
	}
}

// TestAdminCodeEndsHeldTOTPProof pins the held proof's end: a passkey
// registration begun with a TOTP proof is refused at its finish after a
// second_factor or everything code, which ends the session it began in:
// ErrSessionGone, and nothing stored.
func TestAdminCodeEndsHeldTOTPProof(t *testing.T) {
	t.Parallel()
	for _, lost := range []account.Lost{account.LostSecondFactor, account.LostEverything} {
		t.Run(string(lost), func(t *testing.T) {
			t.Parallel()
			f, fu := factorFixture(t, nil)
			pc, err := f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), fu.pr, account.ProofCode(access.NewSecret(codeAt(fu.totp, f.nextStep()))))
			if err != nil {
				t.Fatalf("PasskeyRegisterBegin with a TOTP proof: %v", err)
			}
			issueCode(t, f, fu.u, account.AdminCodeOptions{Lost: lost})
			dev := accesstest.NewPasskeyDevice(t)
			_, err = f.svc.PasskeyRegisterFinish(t.Context(), fu.pr, pc.ID, bytes.NewReader(dev.Register(pc.Options)))
			if !errors.Is(err, account.ErrSessionGone) {
				t.Errorf("the finish after the code = %v, want ErrSessionGone", err)
			}
			if n := len(passkeysOf(t, f.mem, fu.u.ID)); n != 0 {
				t.Errorf("the finish stored %d passkeys, want none", n)
			}
		})
	}
}
