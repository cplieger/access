package account_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// looseStore answers a read by key with the record stored under another
// key, as a store doing a prefix or collated lookup that matched another
// row: a read by hash in a View, or by the Authenticator outside one, for
// the hashes in reads, inside an Update for those in tx, a user read by name
// or identity in either for those in names and links, and a user read by
// WebAuthn handle in a View for those in handles. A passkey read in a View of
// a user in refusePasskeys fails.
type looseStore struct {
	account.Store
	reads, tx      map[access.HashKey]access.Hash
	names          map[string]string
	handles        map[string][]byte
	refusePasskeys map[int64]bool
	links          map[access.OIDCIdentity]access.OIDCIdentity
	updates        atomic.Int32
	mu             sync.Mutex
}

// withLoose puts ls in front of the Config's store.
func withLoose(ls *looseStore) func(*account.Config) {
	return func(c *account.Config) {
		ls.Store = c.Store
		c.Store = ls
	}
}

func newLooseStore() *looseStore {
	return &looseStore{
		reads: map[access.HashKey]access.Hash{}, tx: map[access.HashKey]access.Hash{},
		names: map[string]string{}, handles: map[string][]byte{}, refusePasskeys: map[int64]bool{}, links: map[access.OIDCIdentity]access.OIDCIdentity{},
	}
}

// answerName and answerLink make the store answer a user read of from with
// the user stored under to.
func (s *looseStore) answerName(from, to string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.names[from] = to
}

func (s *looseStore) answerLink(from, to access.OIDCIdentity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.links[from] = to
}

func (s *looseStore) name(n string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if to, ok := s.names[n]; ok {
		return to
	}
	return n
}

// answerHandle makes the store answer a user read of the handle from with
// the user stored under the handle to.
func (s *looseStore) answerHandle(from, to []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handles[string(from)] = to
}

func (s *looseStore) handle(h []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if to, ok := s.handles[string(h)]; ok {
		return to
	}
	return h
}

func (s *looseStore) link(id access.OIDCIdentity) access.OIDCIdentity {
	s.mu.Lock()
	defer s.mu.Unlock()
	if to, ok := s.links[id]; ok {
		return to
	}
	return id
}

// errPasskeyRead is a passkey read the loose store refuses.
var errPasskeyRead = errors.New("loose store: the passkey read failed")

// refusePasskeysOf makes a passkey read of userID fail.
func (s *looseStore) refusePasskeysOf(userID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refusePasskeys[userID] = true
}

// answerRead and answerInTx make the store answer a read of from with the
// record stored under to.
func (s *looseStore) answerRead(from, to access.Hash) { s.set(s.reads, from, to) }
func (s *looseStore) answerInTx(from, to access.Hash) { s.set(s.tx, from, to) }

func (s *looseStore) set(m map[access.HashKey]access.Hash, from, to access.Hash) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m[from.Key()] = to
}

func (s *looseStore) redirect(m map[access.HashKey]access.Hash, h access.Hash) access.Hash {
	s.mu.Lock()
	defer s.mu.Unlock()
	if to, ok := m[h.Key()]; ok {
		return to
	}
	return h
}

func (s *looseStore) SessionByHash(ctx context.Context, h access.Hash) (*access.Session, bool, error) {
	return accesstest.Direct(s.Store).SessionByHash(ctx, s.redirect(s.reads, h))
}

func (s *looseStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	s.updates.Add(1)
	return s.Store.Update(ctx, func(tx account.Tx) error { return fn(looseTx{Tx: tx, s: s, hashes: s.tx}) })
}

func (s *looseStore) View(ctx context.Context, fn func(account.Tx) error) error {
	return s.Store.View(ctx, func(tx account.Tx) error { return fn(looseTx{Tx: tx, s: s, hashes: s.reads, view: true}) })
}

// looseTx redirects a read by hash through hashes: tx inside an Update,
// reads inside a View.
type looseTx struct {
	account.Tx
	s      *looseStore
	hashes map[access.HashKey]access.Hash
	view   bool
}

func (t looseTx) UserByWebAuthnHandle(ctx context.Context, h []byte) (*access.User, bool, error) {
	if t.view {
		h = t.s.handle(h)
	}
	return t.Tx.UserByWebAuthnHandle(ctx, h)
}

func (t looseTx) PasskeysByUserID(ctx context.Context, userID int64) ([]access.PasskeyCredential, error) {
	t.s.mu.Lock()
	refused := t.view && t.s.refusePasskeys[userID]
	t.s.mu.Unlock()
	if refused {
		return nil, errPasskeyRead
	}
	return t.Tx.PasskeysByUserID(ctx, userID)
}

func (t looseTx) UserByUsername(ctx context.Context, name string) (*access.User, bool, error) {
	return t.Tx.UserByUsername(ctx, t.s.name(name))
}

func (t looseTx) UserByOIDC(ctx context.Context, id access.OIDCIdentity) (*access.User, bool, error) {
	return t.Tx.UserByOIDC(ctx, t.s.link(id))
}

func (t looseTx) SessionByHash(ctx context.Context, h access.Hash) (*access.Session, bool, error) {
	return t.Tx.SessionByHash(ctx, t.s.redirect(t.hashes, h))
}

func (t looseTx) OneTimeTokenByHash(ctx context.Context, h access.Hash) (access.OneTimeToken, bool, error) {
	return t.Tx.OneTimeTokenByHash(ctx, t.s.redirect(t.hashes, h))
}

func (t looseTx) ConsumeOneTimeToken(ctx context.Context, h access.Hash, now time.Time) (access.OneTimeToken, bool, error) {
	return t.Tx.ConsumeOneTimeToken(ctx, t.s.redirect(t.hashes, h), now)
}

// bobPassword is bob's own password, which alice's name must not sign in.
const bobPassword = "bob-own-battery-staple-41" // gitleaks:allow (test fixture password)

// putToken stores a live one-time token of purpose and rights whose
// plaintext is plain, and returns its hash.
func putToken(t *testing.T, s account.Store, plain masked.Secret, purpose access.TokenPurpose, rights []string) access.Hash {
	t.Helper()
	now := time.Now()
	h := tokenHashOf(plain)
	if err := accesstest.Direct(s).CreateOneTimeToken(t.Context(), access.OneTimeToken{ID: h.Reveal()[:32], Hash: h, Purpose: purpose, Rights: rights, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("CreateOneTimeToken: %v", err)
	}
	return h
}

// tokenKept fails t unless a live token is stored under h.
func tokenKept(t *testing.T, s account.Store, h access.Hash, what string) {
	t.Helper()
	if _, found, err := accesstest.Direct(s).OneTimeTokenByHash(t.Context(), h); err != nil || !found {
		t.Errorf("%s after the refusal: found %t, %v; want it kept", what, found, err)
	}
}

// noUser fails t when name is a stored user.
func noUser(t *testing.T, s account.Store, name string) {
	t.Helper()
	if u, found, err := accesstest.Direct(s).UserByUsername(t.Context(), name); err != nil || found {
		t.Errorf("user %s = %+v, %t, %v; want none", name, u, found, err)
	}
}

// TestKeyedReadsRecheckKey: account store contract rules 3, 4 and 20, a
// name, an identity and a hash are unique keys compared exactly and read
// back as written, so a record a store answers for a key it does not hold
// is not the record asked for, and nothing is decided or written on it.
func TestKeyedReadsRecheckKey(t *testing.T) {
	t.Parallel()
	t.Run("logout_answered_with_another_users_session", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f := newFixture(t, options{edit: withLoose(ls)})
		bob := mustUser(t, f.mem, "bob@home", userRights)
		sess := sessionOf(t, f.mem, bob, time.Minute)
		presented := access.SessionHash("a-cookie-no-session-holds")
		ls.answerInTx(presented, sess.TokenHash)
		if err := f.svc.Logout(t.Context(), presented); err != nil {
			t.Fatalf("Logout = %v, want nil: no session holds the hash", err)
		}
		if _, found, err := f.mem.SessionByHash(t.Context(), sess.TokenHash); err != nil || !found {
			t.Errorf("bob's session after alice's logout: found %t, %v; want it kept", found, err)
		}
		for _, ev := range f.events.all() {
			if ev.Kind == account.EventSessionRevoked {
				t.Errorf("Logout journalled %+v, want no revocation", ev)
			}
		}
	})
	t.Run("sign_in_presenting_a_hash_no_session_holds", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		p := newPW(t, pwOptions{edit: withLoose(ls)})
		alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		other := sessionOf(t, p.mem, alice, time.Minute)
		presented := access.SessionHash("a-cookie-no-session-holds")
		ls.answerInTx(presented, other.TokenHash)
		c := clientAt(1)
		c.Secure, c.Presented = true, presented
		in, err := p.login(t.Context(), c, "alice@home", goodPassword)
		if err != nil {
			t.Fatalf("PasswordLogin = %v", err)
		}
		want := []string{other.ID, in.Session.ID}
		slices.Sort(want)
		if got := sessionIDsOf(t, p.fixture, alice.ID); !slices.Equal(got, want) {
			t.Errorf("alice's sessions = %v, want her other device's %s kept beside the new %s", got, other.ID, in.Session.ID)
		}
	})
	t.Run("setup_token_read_answered_with_another", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f := newFixture(t, options{edit: withLoose(ls)})
		held := putToken(t, f.mem, masked.NewSecret("the-issued-setup-token"), access.PurposeSetup, nil)
		wrong := masked.NewSecret("a-guessed-setup-token")
		ls.answerRead(tokenHashOf(wrong), held)
		ls.updates.Store(0)
		_, err := f.svc.SetupWithPassword(t.Context(), localClient, account.SetupPassword{Token: wrong, Username: "root@home", Password: masked.NewSecret(goodPassword)})
		if !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("setup with a token no record holds = %v, want access.ErrTokenInvalid", err)
		}
		tokenKept(t, f.mem, held, "the issued setup token")
		noUser(t, f.mem, "root@home")
		if n := ls.updates.Load(); n != 0 {
			t.Errorf("setup ran %d Updates, want none: the token is refused at its read", n)
		}
	})
	t.Run("setup_token_consume_answered_with_another", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f := newFixture(t, options{edit: withLoose(ls)})
		presented := masked.NewSecret("the-presented-setup-token")
		own := putToken(t, f.mem, presented, access.PurposeSetup, nil)
		other := putToken(t, f.mem, masked.NewSecret("another-setup-token"), access.PurposeSetup, nil)
		ls.answerInTx(own, other)
		_, err := f.svc.SetupWithPassword(t.Context(), localClient, account.SetupPassword{Token: presented, Username: "root@home", Password: masked.NewSecret(goodPassword)})
		if !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("setup whose consume answered another token = %v, want access.ErrTokenInvalid", err)
		}
		tokenKept(t, f.mem, own, "the presented setup token")
		tokenKept(t, f.mem, other, "the other setup token")
		noUser(t, f.mem, "root@home")
	})
	t.Run("invite_read_answered_with_another", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f := newFixture(t, options{edit: withLoose(ls)})
		mustUser(t, f.mem, "root@home", adminRights)
		held := putToken(t, f.mem, masked.NewSecret("the-issued-invite"), access.PurposeInvite, userRights)
		wrong := masked.NewSecret("a-guessed-invite")
		ls.answerRead(tokenHashOf(wrong), held)
		ls.updates.Store(0)
		_, err := f.svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: wrong, Password: masked.NewSecret(goodPassword)})
		if !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("acceptance of an invite no record holds = %v, want access.ErrTokenInvalid", err)
		}
		tokenKept(t, f.mem, held, "the issued invite")
		noUser(t, f.mem, "carol@home")
		if n := ls.updates.Load(); n != 0 {
			t.Errorf("the acceptance ran %d Updates, want none: the invite is refused at its read", n)
		}
	})
	t.Run("invite_consume_answered_with_an_admin_invite", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f := newFixture(t, options{edit: withLoose(ls)})
		mustUser(t, f.mem, "root@home", adminRights)
		presented := masked.NewSecret("the-presented-user-invite")
		own := putToken(t, f.mem, presented, access.PurposeInvite, userRights)
		admin := putToken(t, f.mem, masked.NewSecret("an-admin-invite"), access.PurposeInvite, adminRights)
		ls.answerInTx(own, admin)
		_, err := f.svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: presented, Password: masked.NewSecret(goodPassword)})
		if !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("acceptance whose consume answered the admin invite = %v, want access.ErrTokenInvalid", err)
		}
		tokenKept(t, f.mem, own, "the presented invite")
		tokenKept(t, f.mem, admin, "the admin invite")
		noUser(t, f.mem, "carol@home")
	})
	t.Run("password_sign_in_answered_with_another_users_row", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		p := newPW(t, pwOptions{edit: withLoose(ls)})
		passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		bob := passwordUser(t, p.mem, p.hasher, "bob@home", bobPassword)
		ls.answerName("alice@home", "bob@home")
		if _, err := p.login(t.Context(), clientAt(1), "alice@home", bobPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("alice's name with bob's password = %v, want ErrInvalidCredentials", err)
		}
		if n := len(sessionsOf(t, p.mem, bob.ID)); n != 0 {
			t.Errorf("bob holds %d sessions, want none", n)
		}
	})
	t.Run("admin_link_answered_with_another_users_row", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f, _, _ := adminLinkFixture(t, pwOptions{edit: withLoose(ls)}, nil)
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", bobPassword)
		issued := issueFor(t, f, socket, bob, account.TemporaryPasswordOptions{})
		ls.answerName("alice@home", "bob@home")
		id := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "pending-sub"}
		if err := f.adminLink(t, localClient, pendingOf(t, f.svc, id), "alice@home", issued.Password.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("an admin link naming alice with bob's temporary password = %v, want ErrInvalidCredentials", err)
		}
		requireUnlinked(t, f, bob)
		if _, found := tempRecord(t, f.mem, bob.ID); !found {
			t.Error("the refused link spent bob's temporary password")
		}
	})
	linkedBob := func(t *testing.T, ls *looseStore, rules func() account.Rules) (*oidcFixture, *access.User) {
		t.Helper()
		f := newOIDCFixture(t, rigFor(t, "carol-sub"), pwOptions{edit: withLoose(ls), rules: rules})
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", bobPassword)
		bobID := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "bob-sub"}
		linkIdentity(t, f.mem, bob, bobID)
		ls.answerLink(f.rig.identity(), bobID)
		return f, storedUser(t, f.mem, bob.ID)
	}
	t.Run("oidc_sign_in_answered_with_another_users_link", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f, bob := linkedBob(t, ls, nil)
		out, err := f.complete(t, localClient, f.signInFlow(t))
		if err != nil || out.Kind != account.OutcomeNotLinked {
			t.Errorf("carol's sign-in = (%+v, %v), want her identity pending as not linked", out, err)
		}
		if n := len(sessionsOf(t, f.mem, bob.ID)); n != 0 {
			t.Errorf("bob holds %d sessions, want none", n)
		}
	})
	t.Run("oidc_refusal_answered_with_another_users_link", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		staff := rulesWith(func(r *account.Rules) {
			r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}
		})
		f, bob := linkedBob(t, ls, staff)
		bob.Enabled = false
		if err := f.mem.UpdateUser(t.Context(), bob); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		mark := len(f.events.all())
		if _, err := f.complete(t, localClient, f.signInFlow(t)); !errors.Is(err, account.ErrNotAdmitted) {
			t.Errorf("carol's refused sign-in = %v, want ErrNotAdmitted: no user holds her identity", err)
		}
		for _, ev := range f.events.all()[mark:] {
			if ev.UserID == bob.ID {
				t.Errorf("the refusal journalled %+v against bob", ev)
			}
		}
	})
}

// TestFailureMissReadsAsZero: a failure-record read that answers found
// false is a zero record, whatever value the store puts beside it (rule 1
// pins only found). A counted password attempt on a name with no record
// writes count 1 unlocked, a masked one a zero-count row, and a TOTP code
// is checked rather than refused as method_locked.
func TestFailureMissReadsAsZero(t *testing.T) {
	t.Parallel()
	unlocked := func(t *testing.T, s account.Store, svc *account.Service, m access.Method, count int) {
		t.Helper()
		if rec, found := failureOf(t, s, svc, "alice@home", m); !found || rec.Count != count || rec.Locked || rec.Unreported {
			t.Errorf("alice's %s record after an attempt on a miss = (%+v, %t), want count %d, unlocked", m, rec, found, count)
		}
	}
	t.Run("password", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		p := newPW(t, pwOptions{store: fs, limiter: func(c *ratelimit.Config) {
			c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour}
		}})
		passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		fs.dirtyMisses.Store(true)
		if _, err := p.login(t.Context(), clientAt(1), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) || failreason.Of(err) != "" {
			t.Fatalf("a counted wrong password on a miss = %v, want the bare ErrInvalidCredentials", err)
		}
		unlocked(t, p.mem, p.svc, access.MethodPassword, 1)
		if err := p.mem.DeleteAuthFailures(t.Context(), account.FailureName(p.svc, "alice@home"), []access.Method{access.MethodPassword}); err != nil {
			t.Fatalf("DeleteAuthFailures: %v", err)
		}
		if _, err := p.login(t.Context(), clientAt(2), "alice@home", wrongPassword); failreason.Of(err) != failreason.AccountLimited {
			t.Fatalf("an attempt past the full window = %v, want a masked one", err)
		}
		unlocked(t, p.mem, p.svc, access.MethodPassword, 0)
	})
	t.Run("totp_code", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{store: fs})
		_, ticket, _ := codeTicket(t, f, clientAt(1))
		fs.dirtyMisses.Store(true)
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, "000000"); codeReason(err) != account.ReasonCodeInvalid {
			t.Fatalf("a wrong code on a miss = %v, want a CodeError of ReasonCodeInvalid", err)
		}
		unlocked(t, f.mem, f.svc, access.MethodTOTP, 1)
	})
}
