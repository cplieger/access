package account_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// storeState is every record a MemStore holds, each hash replaced by its
// revealed form in hashes, so two reads of one state compare equal.
type storeState struct {
	users    []access.User
	sessions []access.Session
	browsers []access.Browser
	passkeys []access.PasskeyCredential
	totps    []access.TOTP
	keys     []access.Key
	tokens   []access.OneTimeToken
	failures []account.FailureCount
	log      []account.LogEntry
	temps    []access.TemporaryPassword
	checks   []account.ProviderCheck
	hashes   []string
}

func revealed(h access.Hash) string {
	if h.IsZero() {
		return ""
	}
	return h.Reveal()
}

// snapshot reads w's store, with the failure records of names.
func snapshot(t *testing.T, w *opWorld, names []string) storeState {
	t.Helper()
	ctx := t.Context()
	var st storeState
	users, err := w.mem.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	slices.SortFunc(users, func(a, b access.User) int { return cmp.Compare(a.ID, b.ID) })
	for _, u := range users {
		ss, err := w.mem.SessionsByUserID(ctx, u.ID)
		if err != nil {
			t.Fatalf("SessionsByUserID: %v", err)
		}
		slices.SortFunc(ss, func(a, b access.Session) int { return cmp.Compare(a.ID, b.ID) })
		for _, s := range ss {
			st.hashes = append(st.hashes, revealed(s.TokenHash))
			s.TokenHash = access.Hash{}
			st.sessions = append(st.sessions, s)
		}
		bs, err := accesstest.Direct(w.mem).BrowsersByUserID(ctx, u.ID)
		if err != nil {
			t.Fatalf("BrowsersByUserID: %v", err)
		}
		slices.SortFunc(bs, func(a, b access.Browser) int { return cmp.Compare(a.ID, b.ID) })
		for _, b := range bs {
			st.hashes = append(st.hashes, revealed(b.TokenHash))
			b.TokenHash = access.Hash{}
			st.browsers = append(st.browsers, b)
		}
		st.passkeys = append(st.passkeys, passkeysOf(t, w.mem, u.ID)...)
		if rec, found := tempRecord(t, w.mem, u.ID); found {
			st.hashes = append(st.hashes, revealed(rec.Hash))
			rec.Hash = access.Hash{}
			st.temps = append(st.temps, rec)
		}
		if rec, found, err := w.mem.ProviderCheckByUserID(ctx, u.ID); err != nil {
			t.Fatalf("ProviderCheckByUserID: %v", err)
		} else if found {
			st.checks = append(st.checks, rec)
		}
		if rec, found := totpRecord(t, w.mem, u.ID); found {
			st.totps = append(st.totps, rec)
		}
		st.hashes = append(st.hashes, revealed(u.PasswordHash))
		u.PasswordHash = access.Hash{}
		st.users = append(st.users, u)
	}
	slices.SortFunc(st.passkeys, func(a, b access.PasskeyCredential) int { return cmp.Compare(a.ID, b.ID) })
	keys, err := w.mem.ListAPIKeys(ctx)
	if err != nil {
		t.Fatalf("ListAPIKeys: %v", err)
	}
	slices.SortFunc(keys, func(a, b access.Key) int { return cmp.Compare(a.ID, b.ID) })
	for _, k := range keys {
		st.hashes = append(st.hashes, revealed(k.KeyHash))
		k.KeyHash = access.Hash{}
		st.keys = append(st.keys, k)
	}
	toks, err := w.mem.LiveOneTimeTokens(ctx, []access.TokenPurpose{access.PurposeSetup, access.PurposeInvite, access.PurposePasswordLink}, time.Time{})
	if err != nil {
		t.Fatalf("LiveOneTimeTokens: %v", err)
	}
	slices.SortFunc(toks, func(a, b access.OneTimeToken) int { return cmp.Compare(revealed(a.Hash), revealed(b.Hash)) })
	for _, tok := range toks {
		st.hashes = append(st.hashes, revealed(tok.Hash))
		tok.Hash = access.Hash{}
		st.tokens = append(st.tokens, tok)
	}
	st.log = logOf(t, w.mem)
	for _, name := range names {
		for _, m := range []access.Method{access.MethodPassword, access.MethodPasskey} {
			rec, found, err := w.mem.AuthFailure(ctx, account.FailureRef{Name: account.FailureName(w.svc, name), Method: m})
			if err != nil {
				t.Fatalf("AuthFailure: %v", err)
			}
			if found {
				st.failures = append(st.failures, rec)
			}
		}
	}
	return st
}

// stateDiff names each kind of record that differs between two states,
// with the first differing element of each.
func stateDiff(a, b storeState) []string {
	var out []string
	add := func(kind string, x, y any) {
		xv, yv := reflect.ValueOf(x), reflect.ValueOf(y)
		if xv.Len() != yv.Len() {
			out = append(out, fmt.Sprintf("%s: %d records, then %d", kind, xv.Len(), yv.Len()))
			return
		}
		for i := range xv.Len() {
			if !reflect.DeepEqual(xv.Index(i).Interface(), yv.Index(i).Interface()) {
				out = append(out, fmt.Sprintf("%s[%d]: %+v, then %+v", kind, i, xv.Index(i).Interface(), yv.Index(i).Interface()))
				return
			}
		}
	}
	add("users", a.users, b.users)
	add("sessions", a.sessions, b.sessions)
	add("browsers", a.browsers, b.browsers)
	add("passkeys", a.passkeys, b.passkeys)
	add("totps", a.totps, b.totps)
	add("keys", a.keys, b.keys)
	add("tokens", a.tokens, b.tokens)
	add("failures", a.failures, b.failures)
	add("log", a.log, b.log)
	add("temporary passwords", a.temps, b.temps)
	add("provider checks", a.checks, b.checks)
	add("hashes", a.hashes, b.hashes)
	return out
}

// txScenario is one multi-record operation. prep arranges it in w and
// returns the call, and done checks the state a committed call leaves.
type txScenario struct {
	prep  func(t *testing.T, w *opWorld) (call func(ctx context.Context) error, done func(t *testing.T))
	name  string
	world worldOptions
	// counted names the user whose current password the call checks: its
	// first write, the counted attempt, commits on its own before the
	// compare, so a later failure leaves that one count.
	counted string
}

// burden gives u two more sessions, a key that issued an invite, a locked
// password and a known browser, so a deletion has every kind of record to remove.
func burden(t *testing.T, w *opWorld, u *access.User) {
	t.Helper()
	putSession(t, w.mem, liveSession(t, u))
	putSession(t, w.mem, liveSession(t, u))
	k := w.storedKey(t, u, "read")
	seedToken(t, w.mem, access.PurposeInvite, k.ID, time.Hour)
	lockPassword(t, w.mem, w.svc, u)
	knownCookie(t, w.mem, u)
}

// usersKey is a key of root's carrying both permission rights, minted
// out of band, with its principal.
func (w *opWorld) usersKey(t *testing.T) minted {
	t.Helper()
	return w.mint(t, account.OutOfBand("socket"), w.root.ID, account.NewKey{Label: uniqueLabel(), Rights: adminRights})
}

// tokensGone fails for every live invite gone matches.
func tokensGone(t *testing.T, w *opWorld, gone func(access.OneTimeToken) bool) {
	t.Helper()
	toks, err := w.mem.LiveOneTimeTokens(t.Context(), []access.TokenPurpose{access.PurposeInvite}, time.Now())
	if err != nil {
		t.Fatalf("LiveOneTimeTokens: %v", err)
	}
	for _, tok := range toks {
		if gone(tok) {
			t.Errorf("token %s issued by key %d remains", tok.Purpose, tok.IssuedByKey)
		}
	}
}

func txScenarios() []txScenario {
	scoped := worldOptions{}
	return []txScenario{
		{name: "setup_password", world: worldOptions{empty: true}, prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			return func(ctx context.Context) error {
					_, err := w.svc.SetupWithPassword(ctx, localClient, account.SetupPassword{Username: "owner@home", Password: masked.NewSecret(goodPassword)})
					return err
				}, func(t *testing.T) {
					u, found, err := w.mem.UserByUsername(t.Context(), "owner@home")
					if err != nil || !found || !u.May(access.RightUsers) || len(sessionsOf(t, w.mem, u.ID)) != 1 {
						t.Errorf("owner = %+v, %t, %v; want an admin with one session", u, found, err)
					}
				}
		}},
		{name: "invite_acceptance", prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			inv, err := w.svc.CreateInvite(t.Context(), w.recent(t, w.root), account.NewUser{Username: "invitee@home", Rights: plainRights}, 0, account.DeliverLink)
			if err != nil {
				t.Fatalf("CreateInvite = %v", err)
			}
			return acceptCall(w, inv), acceptedCheck(w, inv)
		}},
		{name: "set_password", counted: "alice@home", prep: setPasswordCheck(goodPassword)},
		{name: "first_password", prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			u := storedUser(t, w.mem, w.alice.ID)
			u.PasswordHash = access.Hash{}
			if err := w.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			return setPasswordCheck("")(t, w)
		}},
		{name: "temporary_password_on_the_server", prep: wayBack(func(ctx context.Context, w *opWorld, _ access.Principal) error {
			_, err := w.svc.SetTemporaryPassword(ctx, account.OutOfBand("socket"), w.alice.ID, account.TemporaryPasswordOptions{ResetSecondFactor: true})
			return err
		})},
		{name: "temporary_password_by_an_admin", prep: wayBack(func(ctx context.Context, w *opWorld, admin access.Principal) error {
			_, err := w.svc.GiveTemporaryPassword(ctx, admin, w.alice.ID)
			return err
		})},
		{name: "lost_phone", prep: wayBack(func(ctx context.Context, w *opWorld, admin access.Principal) error {
			_, err := w.svc.RemoveFactors(ctx, admin, w.alice.ID, account.Lost{TOTP: true})
			return err
		})},
		{name: "relink", prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			call, done := wayBack(func(ctx context.Context, w *opWorld, _ access.Principal) error {
				_, err := w.svc.AdminRelinkOIDC(ctx, account.OutOfBand("socket"), w.alice.ID, account.TemporaryPasswordOptions{})
				return err
			})(t, w)
			return call, func(t *testing.T) {
				done(t)
				if _, found, err := w.mem.ProviderCheckByUserID(t.Context(), w.alice.ID); err != nil || found || !storedUser(t, w.mem, w.alice.ID).OIDC.IsZero() {
					t.Errorf("her link or its check is still there (%t, %v)", found, err)
				}
			}
		}},
		{name: "link_by_mail_used", prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			if _, err := w.mem.DeleteUserPasskeys(t.Context(), w.alice.ID); err != nil { // the link would ask for hers first
				t.Fatalf("DeleteUserPasskeys: %v", err)
			}
			secret := w.passwordLink(t)
			putSession(t, w.mem, liveSession(t, w.alice))
			knownCookie(t, w.mem, w.alice)
			w.storedKey(t, w.alice, "read")
			out, err := w.svc.OpenLink(t.Context(), localClient, secret)
			ticket := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
			return func(ctx context.Context) error {
					_, err := w.svc.SetCredentialPassword(ctx, localClient, ticket, masked.NewSecret(newPassword))
					return err
				}, func(t *testing.T) {
					if !w.verifies(t, w.alice, newPassword) || len(keysOf(t, w.mem, w.alice.ID)) != 1 || len(sessionsOf(t, w.mem, w.alice.ID)) != 0 {
						t.Error("want the new password, the key and no session")
					}
				}
		}},
		{name: "link_pending_oidc_for_linked", prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			storeMode(t, w.mem, account.SSOForLinked)
			p := w.recent(t, w.alice)
			pending := linkCookie(t, w.svc, w.rig.identity(), p)
			return func(ctx context.Context) error {
				_, _, err := w.svc.LinkPendingOIDC(ctx, localClient, p, httptest.NewRecorder(), pendingRequest(ctx, pending), account.AttemptOf(w.svc, pending))
				return err
			}, dormantLinkCheck(w, p.SessionID)
		}},
		{name: "remove_second_last_passkey", prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			p := w.recent(t, w.alice)
			id := passkeysOf(t, w.mem, w.alice.ID)[0].ID
			return func(ctx context.Context) error {
					return w.svc.RemovePasskey(ctx, w.client, p, id, account.Removal{})
				},
				func(t *testing.T) {
					if n := len(passkeysOf(t, w.mem, w.alice.ID)); n != 0 {
						t.Errorf("alice holds %d passkeys", n)
					}
				}
		}},
		{name: "remove_passkey_ending_other_sessions", prep: removalEndingOthers(removals()[0])},
		{name: "remove_totp_ending_other_sessions", prep: removalEndingOthers(removals()[1])},
		{name: "update_user_role_and_enabled", prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			p := w.recent(t, w.root)
			putSession(t, w.mem, liveSession(t, w.alice))
			w.storedKey(t, w.alice, "read")
			return func(ctx context.Context) error {
					_, err := w.svc.UpdateUser(ctx, p, w.alice.ID, account.UserChange{Rights: new(adminRights), Enabled: new(false)})
					return err
				}, func(t *testing.T) {
					u := storedUser(t, w.mem, w.alice.ID)
					if !u.May(access.RightUsers) || u.Enabled || len(sessionsOf(t, w.mem, u.ID)) != 0 || len(keysOf(t, w.mem, u.ID)) != 0 {
						t.Errorf("alice = %s, enabled %t, with sessions or keys left", u.Rights, u.Enabled)
					}
				}
		}},
		{name: "delete_user", prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			p := w.recent(t, w.root)
			burden(t, w, w.alice)
			return func(ctx context.Context) error { return deleteUser(ctx, w.svc, p, w.alice.ID) },
				func(t *testing.T) {
					if stored(t, w.fixture, w.alice.ID) != nil || len(sessionsOf(t, w.mem, w.alice.ID)) != 0 || len(keysOf(t, w.mem, w.alice.ID)) != 0 {
						t.Error("alice, a session or a key of hers remains")
					}
					tokensGone(t, w, func(tok access.OneTimeToken) bool { return tok.IssuedByKey != 0 })
				}
		}},
		{name: "create_api_key_rotating", prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			p := w.recent(t, w.root)
			before := storedSession(t, w.mem, w.root.ID, p.SessionID)
			return func(ctx context.Context) error {
					_, err := w.svc.CreateAPIKey(ctx, account.As(p), w.root.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
					return err
				}, func(t *testing.T) {
					after := storedSession(t, w.mem, w.root.ID, p.SessionID)
					if len(keysOf(t, w.mem, w.root.ID)) != 1 || after.TokenHash.Equal(before.TokenHash) {
						t.Error("want one key and the session rotated")
					}
				}
		}},
		{name: "revoke_api_key_subtree", world: scoped, prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			parent := w.usersKey(t)
			child := w.mint(t, account.As(parent.p), w.root.ID, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
			if _, err := w.svc.CreateInvite(t.Context(), child.p, account.NewUser{Username: "invitee@home", Rights: plainRights}, 0, account.DeliverLink); err != nil {
				t.Fatalf("CreateInvite from the child = %v", err)
			}
			if _, err := w.svc.CreateInvite(t.Context(), parent.p, account.NewUser{Username: "invitee@home", Rights: plainRights}, 0, account.DeliverLink); err != nil {
				t.Fatalf("CreateInvite from the parent = %v", err)
			}
			p := w.recent(t, w.root)
			return func(ctx context.Context) error { return w.svc.RevokeAPIKey(ctx, p, parent.key.ID) },
				func(t *testing.T) {
					if n := len(keysOf(t, w.mem, w.root.ID)); n != 0 {
						t.Errorf("%d keys remain", n)
					}
					tokensGone(t, w, func(tok access.OneTimeToken) bool { return tok.IssuedByKey != 0 })
				}
		}},
		{name: "key_issued_invite_acceptance", world: scoped, prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			inv, err := w.svc.CreateInvite(t.Context(), w.usersKey(t).p, account.NewUser{Username: "invitee@home", Rights: plainRights}, 0, account.DeliverLink)
			if err != nil {
				t.Fatalf("CreateInvite from the key = %v", err)
			}
			done := acceptedCheck(w, inv)
			return acceptCall(w, inv), func(t *testing.T) {
				done(t)
				u, _, _ := w.mem.UserByUsername(t.Context(), "invitee@home")
				if len(u.MadeBy) != 2 || u.MadeBy[0].UserID != w.root.ID || u.MadeBy[1].KeyID == 0 {
					t.Errorf("the invitee came by %v, want root and the key", u.MadeBy)
				}
			}
		}},
		{name: "key_create_user", world: scoped, prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			k := w.usersKey(t)
			return func(ctx context.Context) error {
					_, err := w.svc.CreateUser(ctx, account.As(k.p), account.NewUser{Username: "made@home", Rights: plainRights})
					return err
				}, func(t *testing.T) {
					u, found, _ := w.mem.UserByUsername(t.Context(), "made@home")
					if !found || !slices.Equal(numbered(u.MadeBy), steps(w.root.ID, k.key.ID)) {
						t.Error("want the user made, by root and the key")
					}
				}
		}},
		{name: "key_disable_user", world: scoped, prep: func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
			k := w.usersKey(t)
			putSession(t, w.mem, liveSession(t, w.alice))
			return func(ctx context.Context) error {
					_, err := w.svc.UpdateUser(ctx, k.p, w.alice.ID, account.UserChange{Enabled: new(false)})
					return err
				}, func(t *testing.T) {
					if u := storedUser(t, w.mem, w.alice.ID); u.Enabled || len(sessionsOf(t, w.mem, u.ID)) != 0 {
						t.Error("want alice disabled with no session")
					}
				}
		}},
	}
}

// wayBack is call for alice, who has an authenticator app, a link to the login service,
// a session and a key: she gets a temporary password, and only the key stays as it is.
func wayBack(call func(ctx context.Context, w *opWorld, admin access.Principal) error) func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
	return func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
		storeTOTP(t, w.mem, w.alice)
		linkIdentity(t, w.mem, w.alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice"})
		if err := w.mem.SetProviderCheck(t.Context(), account.ProviderCheck{UserID: w.alice.ID, SignedInAt: time.Now(), GoodAt: time.Now()}); err != nil {
			t.Fatalf("SetProviderCheck: %v", err)
		}
		putSession(t, w.mem, liveSession(t, w.alice))
		w.storedKey(t, w.alice, "read")
		admin := w.recent(t, w.root)
		return func(ctx context.Context) error { return call(ctx, w, admin) }, func(t *testing.T) {
			if _, found := tempRecord(t, w.mem, w.alice.ID); !found || !storedUser(t, w.mem, w.alice.ID).PasswordHash.IsZero() {
				t.Error("want a temporary password in place of hers")
			}
			if len(keysOf(t, w.mem, w.alice.ID)) != 1 || len(sessionsOf(t, w.mem, w.alice.ID)) != 0 {
				t.Error("want the key and no session")
			}
		}
	}
}

// setPasswordCheck is SetPassword from a recent session of alice, who
// holds another session and a key, proving current.
func setPasswordCheck(current string) func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
	return func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
		p := w.recent(t, w.alice)
		putSession(t, w.mem, liveSession(t, w.alice))
		w.storedKey(t, w.alice, "read")
		return func(ctx context.Context) error { _, err := w.setPassword(ctx, p, current, newPassword); return err },
			func(t *testing.T) {
				if !w.verifies(t, w.alice, newPassword) || len(keysOf(t, w.mem, w.alice.ID)) != 1 || len(sessionsOf(t, w.mem, w.alice.ID)) != 1 {
					t.Error("want the new password, the key and only the rotated session")
				}
			}
	}
}

func acceptCall(w *opWorld, inv account.IssuedToken) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := w.svc.AcceptInvitePassword(ctx, localClient, account.AcceptInvite{Token: inv.Plaintext, Password: masked.NewSecret(goodPassword)})
		return err
	}
}

func acceptedCheck(w *opWorld, inv account.IssuedToken) func(*testing.T) {
	return func(t *testing.T) {
		u, found, _ := w.mem.UserByUsername(t.Context(), "invitee@home")
		if !found || len(sessionsOf(t, w.mem, u.ID)) != 1 {
			t.Error("want invitee created with one session")
		}
		if _, found, _ := w.mem.OneTimeTokenByHash(t.Context(), hashOf(inv)); found {
			t.Error("the invite remains")
		}
	}
}

// dormantLinkCheck is a link's state under SSOForLinked: alice linked,
// her password and passkeys kept, and only the linking session left, now
// signed in by OIDC.
func dormantLinkCheck(w *opWorld, current string) func(*testing.T) {
	return func(t *testing.T) {
		u := storedUser(t, w.mem, w.alice.ID)
		if u.OIDC != w.rig.identity() || u.PasswordHash.IsZero() || len(passkeysOf(t, w.mem, u.ID)) == 0 {
			t.Errorf("alice = link %+v, password held %t, %d passkeys; want linked with both kept", u.OIDC, !u.PasswordHash.IsZero(), len(passkeysOf(t, w.mem, u.ID)))
		}
		sessions := sessionsOf(t, w.mem, u.ID)
		if len(sessions) != 1 || sessions[0].ID != current || sessions[0].AuthMethod != access.MethodOIDC {
			t.Errorf("alice's sessions = %+v, want the linking one on MethodOIDC", sessions)
		}
	}
}

func TestTransactionsFailNth(t *testing.T) {
	t.Parallel()
	for _, sc := range txScenarios() {
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()
			for _, panics := range []bool{false, true} {
				n := 1
				for ; ; n++ {
					w := newOpWorld(t, sc.world)
					call, done := sc.prep(t, w)
					names := []string{"owner@home", "root@home", "alice@home", "invitee@home", "made@home"}
					before := snapshot(t, w, names)
					mark := len(w.events.all())
					var err error
					if panics {
						w.fs.panicWrite(n)
						if !crash(func() { err = call(t.Context()) }) {
							w.fs.panicWrite(0)
							if err != nil {
								t.Fatalf("write %d armed to panic: %s = %v", n, sc.name, err)
							}
							done(t)
							break
						}
						w.fs.panicWrite(0)
					} else {
						w.fs.failWrite(n)
						err = call(t.Context())
						w.fs.failWrite(0)
						if err == nil {
							done(t)
							break
						}
						if !errors.Is(err, access.ErrAuthBackend) {
							t.Fatalf("write %d failing: %s = %v, want ErrAuthBackend", n, sc.name, err)
						}
					}
					after := snapshot(t, w, names)
					if sc.counted != "" {
						after.failures = uncounted(t, w, sc.counted, n, after.failures)
					}
					if diff := stateDiff(before, after); len(diff) != 0 {
						t.Errorf("write %d %s: the store changed: %v", n, mode(panics), diff)
					}
					if evs := w.events.all()[mark:]; len(evs) != 0 {
						t.Errorf("write %d %s: %d events fired, first %s", n, mode(panics), len(evs), evs[0].Kind)
					}
				}
				if n < 2 {
					t.Errorf("%s %s committed with its first write armed to fail", sc.name, mode(panics))
				}
			}
		})
	}
}

// uncounted is failures with name's untrusted password record taken out
// after checking that the call's counted attempt left it at one, when the
// write armed at n came after that count's own Update.
func uncounted(t *testing.T, w *opWorld, name string, n int, failures []account.FailureCount) []account.FailureCount {
	t.Helper()
	ref := account.FailureRef{Name: account.FailureName(w.svc, name), Method: access.MethodPassword}
	i := slices.IndexFunc(failures, func(f account.FailureCount) bool { return f.FailureRef == ref })
	switch {
	case n == 1 && i >= 0:
		t.Errorf("write 1, the count, failed and left %s's record at %d", name, failures[i].Count)
	case n > 1 && (i < 0 || failures[i].Count != 1):
		t.Errorf("write %d failed after the count committed; want %s's record at one, got %v", n, name, failures)
	}
	if i >= 0 && n > 1 {
		return slices.Delete(slices.Clone(failures), i, i+1)
	}
	return failures
}

func mode(panics bool) string {
	if panics {
		return "panicking"
	}
	return "failing"
}

func TestLogRollsBackWithChange(t *testing.T) {
	t.Parallel()
	rows := map[string]operation{}
	for _, op := range operations() {
		rows[op.name] = op
	}
	// run arranges the named catalogue call by root's recent session, with
	// one more session of root's to revoke, arms fs and makes the call.
	run := func(t *testing.T, name string, arm func(fs *faultStore)) (*opWorld, storeState, int, error) {
		t.Helper()
		w := newOpWorld(t, worldOptions{})
		p := w.actorFor(t, rows[name].class)
		putSession(t, w.mem, liveSession(t, w.root))
		call := rows[name].prep(t, w, p)
		before, mark := snapshot(t, w, nil), len(w.events.all())
		w.fs.resetRecord()
		arm(w.fs)
		err := call.run(t.Context())
		return w, before, mark, err
	}
	unchanged := func(t *testing.T, w *opWorld, before storeState, mark int, err error) {
		t.Helper()
		if !errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("call = %v, want access.ErrAuthBackend", err)
		}
		if diff := stateDiff(before, snapshot(t, w, nil)); len(diff) != 0 {
			t.Errorf("the store changed: %v", diff)
		}
		if evs := w.events.all()[mark:]; len(evs) != 0 {
			t.Errorf("%d events fired, first %s", len(evs), evs[0].Kind)
		}
	}
	appends := func(fs *faultStore) int {
		n := 0
		for _, c := range fs.recorded() {
			if c.name == "AppendLog" {
				n++
			}
		}
		return n
	}
	for _, name := range []string{"RevokeSession", "SetPassword", "CreateAPIKey"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, before, mark, err := run(t, name, func(fs *faultStore) { fs.failCall("AppendLog") })
			unchanged(t, w, before, mark, err)
		})
	}
	t.Run("second_append_of_SetPassword", func(t *testing.T) {
		t.Parallel()
		w, before, mark, err := run(t, "SetPassword", func(fs *faultStore) { fs.failCallNth("AppendLog", 2) })
		unchanged(t, w, before, mark, err)
		if n := appends(w.fs); n != 2 {
			t.Errorf("AppendLog calls = %d, want password_changed's then the failing user_sessions_revoked's", n)
		}
	})
	t.Run("own_write_fails", func(t *testing.T) {
		t.Parallel()
		w, before, mark, err := run(t, "RevokeSession", func(fs *faultStore) { fs.failCall("DeleteSession") })
		unchanged(t, w, before, mark, err)
		if n := appends(w.fs); n != 0 {
			t.Errorf("AppendLog calls after fn's own write failed = %d, want 0", n)
		}
	})
}
