package conformance

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// peerRow is a per-person write: bob makes it on his own object, alice
// repeats the same request with her own credential.
type peerRow struct {
	// target is bob's object's path value, made fresh for the row.
	target func(t testing.TB, w *world, bob cred) string
	// call is the Go call for principal p on id.
	call  func(ctx context.Context, w *world, p access.Principal, id string) error
	route string
	body  string
}

func int64Of(t testing.TB, id string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatalf("ParseInt(%q): %v", id, err)
	}
	return n
}

func bobsSession(t testing.TB, w *world, _ cred) string {
	t.Helper()
	sessions, err := w.mem.SessionsByUserID(t.Context(), w.user(t, "bob@home").ID)
	if err != nil || len(sessions) == 0 {
		t.Fatalf("SessionsByUserID(bob) = %d, %v", len(sessions), err)
	}
	return sessions[0].ID
}

func bobsBrowser(t testing.TB, w *world, _ cred) string {
	t.Helper()
	token, now := masked.NewSecret(randomHex(t)), time.Now().Truncate(time.Second)
	b := access.Browser{ID: randomHex(t), UserID: w.user(t, "bob@home").ID, TokenHash: access.SessionHash(token.Reveal()), FirstUsed: now, LastUsed: now}
	if err := accesstest.Direct(w.mem).CreateBrowser(t.Context(), b); err != nil {
		t.Fatalf("CreateBrowser: %v", err)
	}
	return b.ID
}

func bobsPasskey(t testing.TB, w *world, _ cred) string {
	t.Helper()
	w.enrolPasskey(t, "bob@home")
	pks, err := w.mem.PasskeysByUserID(t.Context(), w.user(t, "bob@home").ID)
	if err != nil || len(pks) == 0 {
		t.Fatalf("PasskeysByUserID(bob) = %d, %v", len(pks), err)
	}
	return strconv.FormatInt(pks[len(pks)-1].ID, 10)
}

func bobsKey(t testing.TB, w *world, _ cred) string {
	t.Helper()
	return strconv.FormatInt(w.key(t, "bob@home", account.NewKey{Label: randomHex(t), Rights: plainRights}).Key.ID, 10)
}

func peerRows(t testing.TB) []peerRow {
	name := jsonOf(t, accesshttp.NameRequest{Name: "renamed@home"})
	return []peerRow{
		{route: "authSessionRename", body: name, target: bobsSession, call: func(ctx context.Context, w *world, p access.Principal, id string) error {
			return w.svc.RenameSession(ctx, p, account.SessionLabel{ID: id, Label: "renamed@home"})
		}},
		{route: "authSessionRevoke", target: bobsSession, call: func(ctx context.Context, w *world, p access.Principal, id string) error {
			return w.svc.RevokeSession(ctx, p, id)
		}},
		{route: "authBrowserForget", target: bobsBrowser, call: func(ctx context.Context, w *world, p access.Principal, id string) error {
			_, err := w.svc.ForgetBrowser(ctx, p, id)
			return err
		}},
		{route: "authPasskeyRename", body: name, target: bobsPasskey, call: func(ctx context.Context, w *world, p access.Principal, id string) error {
			return w.svc.RenamePasskey(ctx, p, int64Of(t, id), "renamed@home")
		}},
		{route: "authPasskeyRemove", body: "{}", target: bobsPasskey, call: func(ctx context.Context, w *world, p access.Principal, id string) error {
			return w.svc.RemovePasskey(ctx, client(), p, int64Of(t, id), account.Removal{})
		}},
		{route: "authKeyRename", body: name, target: bobsKey, call: func(ctx context.Context, w *world, p access.Principal, id string) error {
			return w.svc.RenameAPIKey(ctx, p, int64Of(t, id), "renamed@home")
		}},
		{route: "authKeyRights", body: `{"rights":["read"]}`, target: bobsKey, call: func(ctx context.Context, w *world, p access.Principal, id string) error {
			return w.svc.SetAPIKeyRights(ctx, p, int64Of(t, id), []string{"read"})
		}},
		{route: "authKeyPause", target: bobsKey, call: func(ctx context.Context, w *world, p access.Principal, id string) error {
			return w.svc.PauseAPIKey(ctx, p, int64Of(t, id))
		}},
		{route: "authKeyResume", target: bobsKey, call: func(ctx context.Context, w *world, p access.Principal, id string) error {
			return w.svc.ResumeAPIKey(ctx, p, int64Of(t, id))
		}},
		{route: "authKeyRotate", target: bobsKey, call: func(ctx context.Context, w *world, p access.Principal, id string) error {
			_, err := w.svc.RotateAPIKey(ctx, account.As(p), int64Of(t, id))
			return err
		}},
		{route: "authKeyRevoke", target: bobsKey, call: func(ctx context.Context, w *world, p access.Principal, id string) error {
			return w.svc.RevokeAPIKey(ctx, p, int64Of(t, id))
		}},
	}
}

// holdings is everything bob holds, as stored.
type holdings struct {
	sessions []access.Session
	passkeys []access.PasskeyCredential
	keys     []access.Key
	browsers []access.Browser
}

func (w *world) holdings(t testing.TB, name string) holdings {
	t.Helper()
	id := w.user(t, name).ID
	s, err1 := w.mem.SessionsByUserID(t.Context(), id)
	p, err2 := w.mem.PasskeysByUserID(t.Context(), id)
	k, err3 := w.mem.ListAPIKeysByUserID(t.Context(), id)
	b, err4 := accesstest.Direct(w.mem).BrowsersByUserID(t.Context(), id)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		t.Fatalf("read %s's holdings: %v", name, err)
	}
	return holdings{sessions: s, passkeys: p, keys: k, browsers: b}
}

// peers is a multi-user world holding users alice and bob, each with a
// session signed in now.
func peers(t testing.TB) (w *world, alice, bob cred) {
	t.Helper()
	w = newWorld(t, policies[1], options{owner: true})
	w.createUser(t, "alice@home", userRights, false)
	w.createUser(t, "bob@home", userRights, false)
	return w, sessionCred(w.session(t, "alice@home", 0)), sessionCred(w.session(t, "bob@home", 0))
}

// TestPeerObjects holds every per-person write to the rule that a person
// reaches only their own sessions, browsers, passkeys and keys (OWASP ASVS 5.0
// V8.2.2, the standard's rule 4.1): alice sending the request bob's
// write succeeds with, on bob's object, through the Go call and through
// the mounted handler, is refused not_found with nothing of bob's changed,
// and bob's own send then succeeds. The single-owner policy holds no
// second person, so this runs under the multi-user policy only.
func TestPeerObjects(t *testing.T) {
	t.Parallel()
	for _, row := range peerRows(t) {
		for _, via := range []string{"go", "http"} {
			t.Run(row.route+"/"+via, func(t *testing.T) {
				t.Parallel()
				w, alice, bob := peers(t)
				id := row.target(t, w, bob)
				before := w.holdings(t, "bob@home")
				var aliceRefused, bobOK bool
				if via == "go" {
					aliceRefused = errors.Is(row.call(t.Context(), w, w.principal(t, alice), id), account.ErrNotFound)
					if !reflect.DeepEqual(w.holdings(t, "bob@home"), before) {
						t.Errorf("alice's call changed bob's holdings")
					}
					bobOK = row.call(t.Context(), w, w.principal(t, bob), id) == nil
				} else {
					aliceRefused = w.call(t, row.route, id, row.body, alice).code() == access.CodeNotFound
					after := w.holdings(t, "bob@home")
					if !reflect.DeepEqual(after, before) {
						t.Errorf("alice's request changed bob's holdings")
					}
					a := w.call(t, row.route, id, row.body, bob)
					bobOK = a.status < 300
				}
				if !aliceRefused {
					t.Errorf("alice's repeat was not refused not_found")
				}
				if !bobOK {
					t.Errorf("bob's own request was refused")
				}
			})
		}
	}
	t.Run("reads", func(t *testing.T) {
		t.Parallel()
		w, alice, bob := peers(t)
		bobsPasskey(t, w, bob)
		bobsKey(t, w, bob)
		bobsBrowser(t, w, bob)
		bobs := w.holdings(t, "bob@home")
		for _, rt := range []string{"authSessions", "authBrowsers", "authPasskeys", "authKeys"} {
			var views []struct {
				ID any `json:"id"`
			}
			w.call(t, rt, "", "", alice).decode(t, &views)
			for _, v := range views {
				for _, s := range bobs.sessions {
					if v.ID == s.ID {
						t.Errorf("%s lists bob's session %s to alice", rt, s.ID)
					}
				}
				for i := range bobs.browsers {
					if v.ID == bobs.browsers[i].ID {
						t.Errorf("%s lists bob's browser %s to alice", rt, bobs.browsers[i].ID)
					}
				}
				for _, p := range bobs.passkeys {
					if v.ID == float64(p.ID) && rt == "authPasskeys" {
						t.Errorf("%s lists bob's passkey %d to alice", rt, p.ID)
					}
				}
				for _, k := range bobs.keys {
					if v.ID == float64(k.ID) && rt == "authKeys" {
						t.Errorf("%s lists bob's key %d to alice", rt, k.ID)
					}
				}
			}
		}
	})
}

// TestPeerObjectsAdminKey holds the admin rows to the standard's rule
// 3.12: somebody who manages users revokes no key of another who does
// (admin_target), which an owner's session does, and their own key revoking
// an invite another lineage issued answers not_found, which their session
// does. A refusal changes nothing.
func TestPeerObjectsAdminKey(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (w *world, aliceKey, bobKey account.CreatedKey) {
		t.Helper()
		w = newWorld(t, policies[1], options{owner: true})
		w.createUser(t, "alice@home", adminRights, false)
		w.createUser(t, "bob@home", adminRights, false)
		aliceKey = w.key(t, "alice@home", account.NewKey{Label: "ops", Rights: adminRights})
		bobKey = w.key(t, "bob@home", account.NewKey{Label: "ops", Rights: adminRights})
		return w, aliceKey, bobKey
	}
	t.Run("key_revoke", func(t *testing.T) {
		t.Parallel()
		w, aliceKey, bobKey := setup(t)
		id := strconv.FormatInt(bobKey.Key.ID, 10)
		before := w.holdings(t, "bob@home")
		for with, c := range map[string]cred{"key": keyCred(aliceKey.Plaintext), "session": sessionCred(w.session(t, "alice@home", 0))} {
			a := w.call(t, "authAdminKeyRevoke", id, "", c)
			var r refusal
			a.decode(t, &r)
			if r.Reason != account.ReasonAdminTarget {
				t.Errorf("alice's %s answered %d %s, want reason admin_target", with, a.status, a.body)
			}
		}
		if !reflect.DeepEqual(w.holdings(t, "bob@home"), before) {
			t.Error("the refused revokes changed bob's keys")
		}
		if a := w.call(t, "authAdminKeyRevoke", id, "", sessionCred(w.session(t, "root@home", 0))); a.status != http.StatusNoContent {
			t.Errorf("the owner's session answered %d %s, want 204", a.status, a.body)
		}
	})
	t.Run("invite_revoke", func(t *testing.T) {
		t.Parallel()
		w, aliceKey, bobKey := setup(t)
		if _, err := w.svc.CreateInvite(t.Context(), w.principal(t, keyCred(bobKey.Plaintext)), account.NewUser{Username: "carol@home", Rights: plainRights}, time.Hour, account.DeliverLink); err != nil {
			t.Fatalf("CreateInvite: %v", err)
		}
		invites := func() []access.OneTimeToken {
			toks, err := w.mem.LiveOneTimeTokens(t.Context(), []access.TokenPurpose{access.PurposeInvite}, time.Now())
			if err != nil {
				t.Fatalf("LiveOneTimeTokens: %v", err)
			}
			return toks
		}
		live := func() int { return len(invites()) }
		inv := invites()[0]
		if got := w.call(t, "authAdminInviteRevoke", inv.ID, "", keyCred(aliceKey.Plaintext)).code(); got != access.CodeNotFound || live() != 1 {
			t.Errorf("alice's key answered %q with %d invites live, want not_found and the invite kept", got, live())
		}
		if a := w.call(t, "authAdminInviteRevoke", inv.ID, "", sessionCred(w.session(t, "alice@home", 0))); a.status != http.StatusNoContent || live() != 0 {
			t.Errorf("alice's session answered %d %s with %d live, want 204 and none", a.status, a.body, live())
		}
	})
}
