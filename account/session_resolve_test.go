package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// staleModes end p's stored session after p was verified, each a way a
// session ends without the request knowing: a revocation, a rotation by a
// concurrent write, and the idle and the absolute deadline passing, each
// alone.
var staleModes = map[string]func(t *testing.T, mem *accesstest.MemStore, p access.Principal){
	"revoked": func(t *testing.T, mem *accesstest.MemStore, p access.Principal) {
		t.Helper()
		if err := mem.DeleteSession(t.Context(), access.SessionRef{ID: p.SessionID, UserID: p.User.ID}); err != nil {
			t.Fatalf("DeleteSession: %v", err)
		}
	},
	"rotated": func(t *testing.T, mem *accesstest.MemStore, p access.Principal) {
		t.Helper()
		rewriteSession(t, mem, p, func(s *access.Session) { _, s.TokenHash = access.GenerateSessionToken() })
	},
	"idle_expired": func(t *testing.T, mem *accesstest.MemStore, p access.Principal) {
		t.Helper()
		rewriteSession(t, mem, p, func(s *access.Session) {
			s.CreatedAt, s.IdleCap = s.CreatedAt.Add(-time.Hour), time.Minute
			s.LastActivity = s.CreatedAt
		})
	},
	"absolute_expired": func(t *testing.T, mem *accesstest.MemStore, p access.Principal) {
		t.Helper()
		rewriteSession(t, mem, p, func(s *access.Session) {
			s.CreatedAt, s.AbsoluteCap = s.CreatedAt.Add(-time.Hour), time.Minute
		})
	},
}

// rewriteSession stores p's session again as edit leaves it, under its ID.
func rewriteSession(t *testing.T, mem *accesstest.MemStore, p access.Principal, edit func(*access.Session)) {
	t.Helper()
	sess, found, err := mem.SessionByHash(t.Context(), p.SessionTokenHash())
	if err != nil || !found {
		t.Fatalf("SessionByHash = %v, %v", found, err)
	}
	next := *sess
	edit(&next)
	if err := mem.DeleteSession(t.Context(), access.SessionRef{ID: sess.ID, UserID: sess.UserID}); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if err := mem.CreateSession(t.Context(), &next); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
}

// staleWrite is a write a session authorises. prepare runs while p's
// session is live and returns the write and a check that the state the
// write would change is as it was.
type staleWrite struct {
	name    string
	prepare func(t *testing.T, w *adminWorld, p access.Principal) (run func() error, kept func(t *testing.T))
}

func noCheck(*testing.T) {}

// otherSession stores a second session of u and returns its principal.
func otherSession(t *testing.T, w *adminWorld, u *access.User) access.Principal {
	t.Helper()
	return w.f.sessionPrincipal(t, u, time.Now())
}

func sessionStored(t *testing.T, mem *accesstest.MemStore, p access.Principal) *access.Session {
	t.Helper()
	sess, found, err := mem.SessionByHash(t.Context(), p.SessionTokenHash())
	if err != nil || !found {
		t.Fatalf("SessionByHash(%s) = %v, %v; want the session kept", p.SessionID, found, err)
	}
	return sess
}

func storedKey(t *testing.T, mem *accesstest.MemStore, id int64) *access.Key {
	t.Helper()
	key, found, err := mem.APIKeyByID(t.Context(), id)
	if err != nil || !found {
		t.Fatalf("APIKeyByID(%d) = %v, %v; want the key kept", id, found, err)
	}
	return key
}

func staleWrites() []staleWrite {
	ownKey := func(t *testing.T, w *adminWorld) *access.Key {
		t.Helper()
		k := w.f.mint(t, account.OutOfBand("test"), w.root.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}})
		return &k.key
	}
	return []staleWrite{
		{"CreateInvite", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			return func() error {
				_, err := w.f.svc.CreateInvite(t.Context(), p, account.NewUser{Username: "late"}, 0)
				return err
			}, noCheck
		}},
		{"RevokeInvite", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			invite, err := w.f.svc.CreateInvite(t.Context(), w.pr, account.NewUser{Username: "colleague"}, 0)
			if err != nil {
				t.Fatalf("CreateInvite: %v", err)
			}
			return func() error { return w.f.svc.RevokeInvite(t.Context(), p, invite.ID) }, noCheck
		}},
		{"CreateUser", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			return func() error {
				_, err := w.f.svc.CreateUser(t.Context(), account.As(p), account.NewUser{Username: "late"})
				return err
			}, noCheck
		}},
		{"UpdateUser", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			return func() error {
					_, err := w.f.svc.UpdateUser(t.Context(), p, w.alice.ID, account.UserChange{Role: new(access.RoleAdmin)})
					return err
				}, func(t *testing.T) {
					if got := stored(t, w.f, w.alice.ID).Role; got != access.RoleUser {
						t.Errorf("alice's role = %q, want %q kept", got, access.RoleUser)
					}
				}
		}},
		{"DeleteUser", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			return func() error { return w.f.svc.DeleteUser(t.Context(), p, w.alice.ID) }, func(t *testing.T) {
				if stored(t, w.f, w.alice.ID) == nil {
					t.Error("alice is deleted, want her kept")
				}
			}
		}},
		{"AdminUnlinkOIDC", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			return func() error { return w.f.svc.AdminUnlinkOIDC(t.Context(), account.As(p), w.alice.ID) }, noCheck
		}},
		{"SetOwner", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			ann := mustOwner(t, w.f.mem, "ann")
			return func() error {
					_, err := w.f.svc.SetOwner(t.Context(), account.As(p), ann.ID, false)
					return err
				}, func(t *testing.T) {
					if !stored(t, w.f, ann.ID).Owner {
						t.Error("ann lost the owner flag, want it kept")
					}
				}
		}},
		{"CreateAPIKey", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			return func() error {
					_, err := w.f.svc.CreateAPIKey(t.Context(), account.As(p), w.root.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}})
					return err
				}, func(t *testing.T) {
					if keys, err := w.f.mem.ListAPIKeysByUserID(t.Context(), w.root.ID); err != nil || len(keys) != 0 {
						t.Errorf("root's keys = %d, %v; want none minted", len(keys), err)
					}
				}
		}},
		{"RotateAPIKey", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			key := ownKey(t, w)
			return func() error {
					_, err := w.f.svc.RotateAPIKey(t.Context(), account.As(p), key.ID)
					return err
				}, func(t *testing.T) {
					if !storedKey(t, w.f.mem, key.ID).KeyHash.Equal(key.KeyHash) {
						t.Error("the key's secret moved, want it kept")
					}
				}
		}},
		{"RevokeAPIKey", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			key := ownKey(t, w)
			return func() error { return w.f.svc.RevokeAPIKey(t.Context(), p, key.ID) }, func(t *testing.T) { storedKey(t, w.f.mem, key.ID) }
		}},
		{"RevokeAnyAPIKey", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			key := ownKey(t, w)
			return func() error { return w.f.svc.RevokeAnyAPIKey(t.Context(), account.As(p), key.ID) }, func(t *testing.T) { storedKey(t, w.f.mem, key.ID) }
		}},
		{"RenameAPIKey", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			key := ownKey(t, w)
			return func() error { return w.f.svc.RenameAPIKey(t.Context(), p, key.ID, "renamed") }, func(t *testing.T) {
				if got := storedKey(t, w.f.mem, key.ID).Label; got != key.Label {
					t.Errorf("the key's label = %q, want %q kept", got, key.Label)
				}
			}
		}},
		{"UpdateProfile", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			return func() error {
					_, err := w.f.svc.UpdateProfile(t.Context(), clientAt(1), p, "Root")
					return err
				}, func(t *testing.T) {
					if got := stored(t, w.f, w.root.ID).DisplayName; got != "" {
						t.Errorf("root's display name = %q, want none", got)
					}
				}
		}},
		{"RenameSession", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			q := otherSession(t, w, w.root)
			return func() error {
					return w.f.svc.RenameSession(t.Context(), p, account.SessionLabel{ID: q.SessionID, Label: "laptop"})
				}, func(t *testing.T) {
					if got := sessionStored(t, w.f.mem, q).Label; got != "" {
						t.Errorf("the other session's label = %q, want none", got)
					}
				}
		}},
		{"RenamePasskey", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			pk := addPasskey(t, w.f.mem, w.root, rpID)
			return func() error { return w.f.svc.RenamePasskey(t.Context(), p, pk.ID, "renamed") }, func(t *testing.T) {
				held, err := w.f.mem.PasskeysByUserID(t.Context(), w.root.ID)
				if err != nil || len(held) != 1 || held[0].Name != pk.Name {
					t.Errorf("root's passkeys = %+v, %v; want %q kept", held, err, pk.Name)
				}
			}
		}},
		{"RevokeSession", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			q := otherSession(t, w, w.root)
			return func() error { return w.f.svc.RevokeSession(t.Context(), p, q.SessionID) }, func(t *testing.T) { sessionStored(t, w.f.mem, q) }
		}},
		{"RevokeOtherSessions", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			q := otherSession(t, w, w.root)
			return func() error { return w.f.svc.RevokeOtherSessions(t.Context(), p) }, func(t *testing.T) { sessionStored(t, w.f.mem, q) }
		}},
		{"UnlinkOIDC", func(t *testing.T, w *adminWorld, p access.Principal) (func() error, func(*testing.T)) {
			linked := stored(t, w.f, w.root.ID)
			linked.OIDC = access.OIDCIdentity{Issuer: "https://idp.example.com", Subject: "root"}
			if err := w.f.mem.UpdateUser(t.Context(), linked); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			return func() error { return w.f.svc.UnlinkOIDC(t.Context(), p) }, func(t *testing.T) {
				if stored(t, w.f, w.root.ID).OIDC.IsZero() {
					t.Error("root's link is removed, want it kept")
				}
			}
		}},
	}
}

// TestSessionWritesResolveTheSession pins rule 3.8's API line: every write a
// session authorises decides on the stored session and its enabled user
// inside its own Update, so a request verified before its session was
// revoked, rotated or expired writes nothing and answers ErrSessionGone
// (OWASP ASVS 5.0 section 7.4.1: a terminated session allows no further
// use).
func TestSessionWritesResolveTheSession(t *testing.T) {
	t.Parallel()
	for _, write := range staleWrites() {
		for mode, stale := range staleModes {
			t.Run(write.name+"/"+mode, func(t *testing.T) {
				t.Parallel()
				w := newAdminWorld(t, options{}, nil)
				p := w.f.sessionPrincipal(t, w.root, time.Now())
				run, kept := write.prepare(t, w, p)
				before := len(w.f.events.all())
				stale(t, w.f.mem, p)
				if err := run(); !errors.Is(err, account.ErrSessionGone) {
					t.Errorf("%s after the session was %s = %v, want ErrSessionGone", write.name, mode, err)
				}
				if n := len(w.f.events.all()) - before; n != 0 {
					t.Errorf("%s after the session was %s journalled %d events, want none", write.name, mode, n)
				}
				kept(t)
			})
		}
	}
}

// TestApplySSOResolvesTheSession is TestSessionWritesResolveTheSession for
// ApplySSO, which needs single sign-on wired.
func TestApplySSOResolvesTheSession(t *testing.T) {
	t.Parallel()
	for mode, stale := range staleModes {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f, root := modeFixture(t, pwOptions{})
			p, _ := f.signedInVia(t, root, access.MethodPassword)
			stale(t, f.mem, p)
			if err := f.svc.ApplySSO(t.Context(), account.As(p), account.SSOAlongside); !errors.Is(err, account.ErrSessionGone) {
				t.Errorf("ApplySSO after the session was %s = %v, want ErrSessionGone", mode, err)
			}
			if _, set := modeOf(t, f.mem); set {
				t.Errorf("the mode is stored after the session was %s, want none", mode)
			}
		})
	}
}

// TestRevokeSessionEndsTheCurrentOneByItsHash pins that revoking the
// current session ends it by its token hash, as Logout does, logged from
// the request's address: once that session is gone the revocation answers
// nil, and a stale credential ends nothing else.
func TestRevokeSessionEndsTheCurrentOneByItsHash(t *testing.T) {
	t.Parallel()
	w := newAdminWorld(t, options{}, nil)
	p := w.f.sessionPrincipal(t, w.root, time.Now())
	mark := logOf(t, w.f.mem)
	if err := w.f.svc.RevokeSession(t.Context(), p, p.SessionID); err != nil {
		t.Fatalf("RevokeSession(current) = %v, want nil", err)
	}
	if _, found, err := w.f.mem.SessionByHash(t.Context(), p.SessionTokenHash()); err != nil || found {
		t.Fatalf("the current session after its revocation = %v, %v; want gone", found, err)
	}
	if !p.IP.IsValid() {
		t.Fatalf("the principal's IP = %v, want the request's address", p.IP)
	}
	if entries := logSince(t, w.f.mem, mark); len(entries) != 1 || entries[0].IP != p.IP {
		t.Errorf("the revocation's log = %+v, want one entry from %v (docs/security-log.md)", entries, p.IP)
	}
	before := len(w.f.events.all())
	if err := w.f.svc.RevokeSession(t.Context(), p, p.SessionID); err != nil {
		t.Errorf("RevokeSession(current) once it is gone = %v, want nil", err)
	}
	if n := len(w.f.events.all()) - before; n != 0 {
		t.Errorf("RevokeSession(current) once it is gone journalled %d events, want none", n)
	}
	sessionStored(t, w.f.mem, w.pr)
}

// TestRevokeSessionByARotatedToken pins that revoking the current session
// by a token a rotation replaced ends nothing: the old hash names no
// session, so the revocation answers nil and the replacement, under the
// same ID, stays.
func TestRevokeSessionByARotatedToken(t *testing.T) {
	t.Parallel()
	w := newAdminWorld(t, options{}, nil)
	p := w.f.sessionPrincipal(t, w.root, time.Now())
	staleModes["rotated"](t, w.f.mem, p)
	before := len(w.f.events.all())
	if err := w.f.svc.RevokeSession(t.Context(), p, p.SessionID); err != nil {
		t.Errorf("RevokeSession(current) by the replaced token = %v, want nil", err)
	}
	if n := len(w.f.events.all()) - before; n != 0 {
		t.Errorf("RevokeSession(current) by the replaced token journalled %d events, want none", n)
	}
	held, err := w.f.mem.SessionsByUserID(t.Context(), w.root.ID)
	if err != nil || !slices.ContainsFunc(held, func(s access.Session) bool { return s.ID == p.SessionID }) {
		t.Errorf("root's sessions = %d, %v; want the replacement of %s kept", len(held), err, p.SessionID)
	}
}

// ageSignIn stores p's session again with its sign-in an hour old and no
// step-up, outside Rules.RecentAuth, as that window ending while a write
// waits in the store leaves it; p keeps the recent copy it was admitted on.
func ageSignIn(t *testing.T, mem *accesstest.MemStore, p access.Principal) {
	t.Helper()
	rewriteSession(t, mem, p, func(s *access.Session) {
		s.AuthTime, s.StepUpTime = s.AuthTime.Add(-time.Hour), time.Time{}
	})
}

// recentAuthClasses are the operation classes a session enters only on a
// recent sign-in.
var recentAuthClasses = []opClass{classRecentAuth, classManageUsers, classCreateKeys}

// TestRecentAuthJudgedOnTheStoredSession pins that every write needing a
// recent sign-in judges it again on the session its own Update resolves: a
// request admitted while recent whose stored sign-in then falls outside
// Rules.RecentAuth writes nothing and answers ErrRecentAuthRequired, so a
// write waiting in the store commits only on the freshness and the
// authority it holds then.
func TestRecentAuthJudgedOnTheStoredSession(t *testing.T) {
	t.Parallel()
	for _, op := range operations() {
		if op.readOnly || !slices.Contains(recentAuthClasses, op.class) {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{empty: op.empty, rules: op.rules})
			p := w.actorFor(t, op.class)
			call := op.prep(t, w, p)
			before := len(w.events.all())
			ageSignIn(t, w.mem, p)
			if err := call.run(t.Context()); !errors.Is(err, access.ErrRecentAuthRequired) {
				t.Errorf("%s once the stored sign-in aged out = %v, want access.ErrRecentAuthRequired", op.name, err)
			}
			if n := len(w.events.all()) - before; n != 0 {
				t.Errorf("%s once the stored sign-in aged out journalled %d events, want none", op.name, n)
			}
		})
	}
	// A record TOTP no longer reads is removed on recent auth alone.
	t.Run("RemoveTOTP_dormant", func(t *testing.T) {
		t.Parallel()
		f := newPK(t, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		sealTOTP(t, f.mem, access.NewEphemeralSealer(), u)
		p := f.sessionPrincipal(t, u, time.Now())
		ageSignIn(t, f.mem, p)
		if err := f.svc.RemoveTOTP(t.Context(), clientAt(1), p, account.Removal{}); !errors.Is(err, access.ErrRecentAuthRequired) {
			t.Errorf("RemoveTOTP of a dormant record once the stored sign-in aged out = %v, want access.ErrRecentAuthRequired", err)
		}
		if _, found := totpRecord(t, f.mem, u.ID); !found {
			t.Error("the dormant record is removed, want it kept")
		}
	})
}
