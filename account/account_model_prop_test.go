package account_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/admincode"
	"github.com/cplieger/access/ratelimit"
	"golang.org/x/text/unicode/norm"
	"pgregory.net/rapid"
)

// TestAccountModel runs random sequences of account operations against a
// model of what each commits, and checks the store against it after every
// step: one enabled owner and an enabled admin, no spent, replaced or ended
// admin code that redeems, no session of a disabled, deleted or
// re-roled user that verifies (OWASP ASVS 5.0 requirement 7.4.2), keys
// inside their parent's scopes and expiry (RFC 6749 §6).
func TestAccountModel(t *testing.T) {
	t.Parallel()
	rig := rigFor(t, "subject-y")
	rapid.Check(t, func(rt *rapid.T) {
		m := newAccountModel(t, rt, rig)
		defer m.close()
		rt.Repeat(map[string]func(*rapid.T){
			"createUser":    m.createUser,
			"signIn":        m.signIn,
			"issueCode":     m.issueCode,
			"redeemCode":    m.redeemCode,
			"replaySpent":   m.replaySpent,
			"setPassword":   m.setPassword,
			"stepUp":        m.stepUp,
			"revokeSession": m.revokeSession,
			"revokeOthers":  m.revokeOthers,
			"updateUser":    m.updateUser,
			"deleteUser":    m.deleteUser,
			"mintKey":       m.mintKey,
			"mintChild":     m.mintChild,
			"mintChain":     m.mintChain,
			"rotateKey":     m.rotateKey,
			"applySSO":      m.applySSO,
			"":              m.check,
		})
	})
}

// modelHasher is a salted SHA-256 of the password's NFC form standing in
// for Argon2id, keeping access.Hasher's Hash and Verify contract, so a run
// of thousands of steps derives in microseconds; the state machine is the
// subject, not the KDF.
type modelHasher struct{}

func (modelHasher) Hash(_ context.Context, password string) (access.Hash, error) {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	return access.NewHash(modelDigest(salt, password)), nil
}

func (modelHasher) HashAnonymous(ctx context.Context, password string) (access.Hash, error) {
	return modelHasher{}.Hash(ctx, password)
}

func (modelHasher) Reserve(context.Context) (account.HashPermit, error) { return modelPermit{}, nil }

func (modelHasher) ReserveAnonymous(context.Context) (account.HashPermit, error) {
	return modelPermit{}, nil
}

type modelPermit struct{}

func (modelPermit) Verify(password string, encoded access.Hash) (ok, needsRehash bool, err error) {
	stored := encoded.Reveal()
	salt, _, found := strings.Cut(stored, "$")
	b, decErr := hex.DecodeString(salt)
	if !found || decErr != nil {
		return false, false, nil
	}
	return subtle.ConstantTimeCompare([]byte(modelDigest(b, password)), []byte(stored)) == 1, false, nil
}

func (modelPermit) Release() {}

func modelDigest(salt []byte, password string) string {
	sum := sha256.Sum256(append(slices.Clone(salt), norm.NFC.String(password)...))
	return hex.EncodeToString(salt) + "$" + hex.EncodeToString(sum[:])
}

type modelUser struct {
	code     access.Secret // the live admin code; zero for none
	codeLost account.Lost
	name     string
	password string // "" holds none
	role     access.Role
	id       int64
	enabled  bool
	owner    bool
	// codeLink is a link code: issued while the mode kept the user's local
	// methods dormant.
	codeLink bool
}

type modelSession struct {
	token  access.Secret
	userID int64
}

type modelKey struct {
	plaintext access.Secret
	expires   time.Time
	old       []access.Secret // superseded secrets, which a revoke ends too
	scopes    []string
	id        int64
	userID    int64
	lineage   []int64
}

// credentialUse is a name and a secret that must never sign it in again.
type credentialUse struct {
	secret access.Secret
	name   string
}

type accountModel struct {
	rt       *rapid.T
	t        *testing.T
	f        *fixture
	limiter  *ratelimit.Limiter
	users    map[int64]*modelUser
	keys     map[int64]*modelKey
	sessions []modelSession
	retired  []modelSession
	revoked  []access.Secret
	spent    []credentialUse // admin codes spent, replaced or ended
	gone     []credentialUse // deleted users' last passwords
	mode     account.SSOMode
	n        int
}

// newAccountModel is a Service with the key scopes,
// single sign-on wired to rig and the model hasher, set up by its owner.
func newAccountModel(t *testing.T, rt *rapid.T, rig *oidcRig) *accountModel {
	l, err := ratelimit.New(t.Context(), permissiveLimits())
	if err != nil {
		rt.Fatalf("ratelimit.New: %v", err)
	}
	o := keyOptions(options{
		cookie: "model_session",
		rules: func() account.Rules {
			r := keyRules()
			r.SetupTokenRequired = func(context.Context, account.Client) bool { return false }
			return r
		},
		hooks: account.Hooks{WrapHasher: func(account.Hashing) account.Hashing { return modelHasher{} }},
		edit: func(c *account.Config) {
			c.Limiter = l
			rig.withOIDC(c)
		},
	}, nil)
	m := &accountModel{rt: rt, t: t, f: newFixture(t, o), limiter: l, users: map[int64]*modelUser{}, keys: map[int64]*modelKey{}}
	pw := m.newPassword()
	in, err := completed(m.f.svc.SetupWithPassword(m.t.Context(), localClient, account.SetupPassword{Username: "owner", Password: access.NewSecret(pw)}))
	if err != nil {
		rt.Fatalf("SetupWithPassword = %v", err)
	}
	m.users[in.User.ID] = &modelUser{name: "owner", password: pw, role: access.RoleAdmin, id: in.User.ID, enabled: true, owner: true}
	m.sessions = append(m.sessions, modelSession{token: in.Token, userID: in.User.ID})
	return m
}

func (m *accountModel) close() {
	_ = m.f.svc.Shutdown(context.Background())
	_ = m.limiter.Shutdown(context.Background())
}

func (m *accountModel) next() int {
	m.n++
	return m.n
}

func (m *accountModel) newPassword() string {
	return fmt.Sprintf("model-horse-%d-caf\u00e9-staple", m.next())
}

func (m *accountModel) client() account.Client { return clientAt(m.next()) }

// dormant is the stored mode keeping u's local methods dormant; the model
// links no identity, so only SSOOnly does, and never for the owner.
func (m *accountModel) dormant(u *modelUser) bool { return !u.owner && m.mode == account.SSOOnly }

func (m *accountModel) owner() *modelUser {
	for _, u := range m.users {
		if u.owner {
			return u
		}
	}
	m.rt.Fatal("the model holds no owner")
	return nil
}

// pickUser draws a user ok accepts, skipping the action before any draw
// when none does.
func (m *accountModel) pickUser(rt *rapid.T, label string, ok func(*modelUser) bool) *modelUser {
	var ids []int64
	for _, id := range slices.Sorted(maps.Keys(m.users)) {
		if ok == nil || ok(m.users[id]) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		rt.Skip("no user fits")
	}
	return m.users[rapid.SampledFrom(ids).Draw(rt, label)]
}

// pickTarget draws the user of an admin change, half the time one holding
// a live session, so the change's revocations meet a session to end.
func (m *accountModel) pickTarget(rt *rapid.T) *modelUser {
	if live := m.sessionsWhere(nil); len(live) > 0 && rapid.Bool().Draw(rt, "signedIn") {
		return m.users[rapid.SampledFrom(live).Draw(rt, "session").userID]
	}
	return m.pickUser(rt, "target", nil)
}

func (m *accountModel) sessionsWhere(ok func(modelSession, *modelUser) bool) []modelSession {
	var out []modelSession
	for _, s := range m.sessions {
		if ok == nil || ok(s, m.users[s.userID]) {
			out = append(out, s)
		}
	}
	return out
}

func (m *accountModel) pickSession(rt *rapid.T, label string, ok func(modelSession, *modelUser) bool) modelSession {
	live := m.sessionsWhere(ok)
	if len(live) == 0 {
		rt.Skip("no session fits")
	}
	return rapid.SampledFrom(live).Draw(rt, label)
}

// adminSession is a session of an enabled admin, the actor of the
// user-management steps.
func adminSession(_ modelSession, u *modelUser) bool {
	return u.enabled && u.role == access.RoleAdmin
}

func (m *accountModel) pickKey(rt *rapid.T) *modelKey {
	if len(m.keys) == 0 {
		rt.Skip("no key")
	}
	return m.keys[rapid.SampledFrom(slices.Sorted(maps.Keys(m.keys))).Draw(rt, "key")]
}

func (m *accountModel) authenticate(s modelSession) (access.Principal, error) {
	req := httptest.NewRequestWithContext(m.t.Context(), http.MethodGet, "https://example.com/", http.NoBody)
	cookie := m.f.authn.Cookie()
	req.AddCookie(&http.Cookie{Name: cookie.CookieName(), Value: s.token.Reveal()})
	return m.f.authn.Authenticate(req)
}

func (m *accountModel) principal(rt *rapid.T, s modelSession) access.Principal {
	p, err := m.authenticate(s)
	if err != nil {
		rt.Fatalf("a live session of user %d does not verify: %v", s.userID, err)
	}
	return p
}

// endSessions retires every session of userID but keep.
func (m *accountModel) endSessions(userID int64, keep *modelSession) {
	m.sessions = slices.DeleteFunc(m.sessions, func(s modelSession) bool {
		if s.userID != userID || (keep != nil && s.token.Reveal() == keep.token.Reveal()) {
			return false
		}
		m.retired = append(m.retired, s)
		return true
	})
}

// rotate replaces s's token with token, retiring the old one.
func (m *accountModel) rotate(s modelSession, token access.Secret) modelSession {
	next := s
	next.token = token
	for i := range m.sessions {
		if m.sessions[i].token.Reveal() == s.token.Reveal() {
			m.sessions[i] = next
		}
	}
	m.retired = append(m.retired, s)
	return next
}

func (m *accountModel) revokeKeys(userID int64) {
	for id, k := range m.keys {
		if k.userID == userID {
			m.revoked = append(append(m.revoked, k.plaintext), k.old...)
			delete(m.keys, id)
		}
	}
}

func (m *accountModel) spend(u *modelUser) {
	m.spent = append(m.spent, credentialUse{secret: u.code, name: u.name})
	u.code, u.codeLost, u.codeLink = access.Secret{}, "", false
}

// endCode spends u's sign-in code, which a change of its account ended (the
// recovery generation raised, or the account deleted). A link code is
// answered from the code table alone, so it stays.
func (m *accountModel) endCode(u *modelUser) {
	if !u.code.IsZero() && !u.codeLink {
		m.spend(u)
	}
}

func requireErr(rt *rapid.T, what string, err, want error) {
	if !errors.Is(err, want) {
		rt.Fatalf("%s = %v, want %v", what, err, want)
	}
}

func (m *accountModel) createUser(rt *rapid.T) {
	role := rapid.SampledFrom([]access.Role{access.RoleUser, access.RoleAdmin}).Draw(rt, "role")
	var pw string
	if rapid.Bool().Draw(rt, "withPassword") {
		pw = m.newPassword()
	}
	actor := socket
	if admins := m.sessionsWhere(adminSession); len(admins) > 0 && rapid.Bool().Draw(rt, "bySession") {
		actor = account.As(m.principal(rt, rapid.SampledFrom(admins).Draw(rt, "admin")))
	}
	name := fmt.Sprintf("user%d", m.next())
	u, err := m.f.svc.CreateUser(m.t.Context(), actor, account.NewUser{Username: name, Role: role})
	if err != nil {
		rt.Fatalf("CreateUser(%s, %s) = %v", name, role, err)
	}
	if pw != "" {
		givePassword(m.t, m.f.mem, modelHasher{}, u, pw)
	}
	m.users[u.ID] = &modelUser{name: name, password: pw, role: role, id: u.ID, enabled: true}
}

// signIn is a password step 1 by a stored or a deleted
// name with its password or a wrong one.
func (m *accountModel) signIn(rt *rapid.T) {
	var targets []credentialUse
	for _, id := range slices.Sorted(maps.Keys(m.users)) {
		targets = append(targets, credentialUse{name: m.users[id].name, secret: access.NewSecret(m.users[id].password)})
	}
	targets = append(targets, m.gone...)
	target := rapid.SampledFrom(targets).Draw(rt, "target")
	pw := target.secret.Reveal()
	if pw == "" || !rapid.Bool().Draw(rt, "correct") {
		pw = wrongPassword
	}
	var u *modelUser
	for _, mu := range m.users {
		if mu.name == target.name {
			u = mu
		}
	}
	out, err := m.f.svc.PasswordLogin(m.t.Context(), m.client(), account.Credentials{Username: target.name, Password: access.NewSecret(pw)})
	if u == nil || !u.enabled || u.password == "" || pw != u.password || m.dormant(u) {
		requireErr(rt, "PasswordLogin("+target.name+")", err, account.ErrInvalidCredentials)
		return
	}
	in, err := completed(out, err)
	if err != nil || in.User.ID != u.id {
		rt.Fatalf("PasswordLogin(%s) = %+v, %v; want a session", u.name, in.Session, err)
	}
	m.sessions = append(m.sessions, modelSession{token: in.Token, userID: u.id})
}

// issueCode is an out-of-band admin code for an enabled user under a drawn
// answer: a link code while the mode keeps the user dormant, and the
// clearing table's effects on what the model holds.
func (m *accountModel) issueCode(rt *rapid.T) {
	u := m.pickUser(rt, "target", func(u *modelUser) bool { return u.enabled })
	lost := rapid.SampledFrom([]account.Lost{account.LostNothing, account.LostSecondFactor, account.LostEverything}).Draw(rt, "lost")
	keep := rapid.Bool().Draw(rt, "keepKeys")
	issued, err := m.f.svc.IssueAdminCode(m.t.Context(), socket, u.id, account.AdminCodeOptions{Lost: lost, KeepKeys: keep})
	link := m.dormant(u)
	if lost == account.LostNothing && !link && u.password == "" {
		requireErr(rt, "IssueAdminCode(nothing) for "+u.name+" holding no password", err, account.ErrAdminCodeUnredeemable)
		return
	}
	if err != nil || issued.Link != link {
		rt.Fatalf("IssueAdminCode(%s, %s) = link %v, %v; want link %v", u.name, lost, issued.Link, err, link)
	}
	if !u.code.IsZero() {
		m.spend(u)
	}
	u.code, u.codeLost, u.codeLink = issued.Code, lost, link
	if lost == account.LostNothing {
		return
	}
	m.endSessions(u.id, nil)
	if lost == account.LostEverything {
		u.password = ""
		if !keep {
			m.revokeKeys(u.id)
		}
	}
}

// redeemCode redeems a live admin code: a link code answers Link and
// spends nothing; a sign-in code misses while the mode keeps its account
// dormant, and that miss deletes it (a code whose kind no longer fits),
// and else is spent and opens the password sign-in or, with no
// password left, the set-credential step, which a new password may
// complete.
func (m *accountModel) redeemCode(rt *rapid.T) {
	u := m.pickUser(rt, "holder", func(u *modelUser) bool { return !u.code.IsZero() })
	c := m.client()
	out, err := m.f.svc.RedeemAdminCode(m.t.Context(), c, u.code)
	what := fmt.Sprintf("RedeemAdminCode(%s, %s)", u.name, u.codeLost)
	switch {
	case u.codeLink:
		if err != nil || !out.Link {
			rt.Fatalf("%s of a link code = %+v, %v; want Link", what, out, err)
		}
		return
	case m.dormant(u):
		requireErr(rt, what+" while the mode keeps the account dormant", err, access.ErrTokenInvalid)
		m.spend(u)
		return
	case err != nil:
		rt.Fatalf("%s = %v", what, err)
	}
	m.spend(u)
	if u.password != "" {
		if out.Pending != nil || out.Username != u.name {
			rt.Fatalf("%s = %+v; want the password sign-in of %s", what, out, u.name)
		}
		return
	}
	if out.Pending == nil || out.Pending.Next != account.NextSetCredential {
		rt.Fatalf("%s = %+v; want a set_credential ticket", what, out.Pending)
	}
	if !rapid.Bool().Draw(rt, "complete") {
		return
	}
	pw := m.newPassword()
	set, err := m.f.svc.SetCredentialPassword(m.t.Context(), c, out.Pending.Ticket, access.NewSecret(pw))
	if err != nil || set.Pending != nil || set.SignedIn.User == nil {
		rt.Fatalf("SetCredentialPassword(%s) = %+v, %v; want a sign-in", u.name, set, err)
	}
	u.password = pw
	m.sessions = append(m.sessions, modelSession{token: set.SignedIn.Token, userID: u.id})
}

// replaySpent presents an admin code already spent, replaced or ended.
func (m *accountModel) replaySpent(rt *rapid.T) {
	if len(m.spent) == 0 {
		rt.Skip("nothing spent")
	}
	use := rapid.SampledFrom(m.spent).Draw(rt, "spent")
	_, err := m.f.svc.RedeemAdminCode(m.t.Context(), m.client(), use.secret)
	requireErr(rt, "a spent admin code of "+use.name, err, access.ErrTokenInvalid)
}

func (m *accountModel) setPassword(rt *rapid.T) {
	s := m.pickSession(rt, "session", nil)
	u := m.users[s.userID]
	// current is u's password as typed, in either canonically equivalent
	// spelling.
	current := rapid.SampledFrom([]string{u.password, norm.NFD.String(u.password)}).Draw(rt, "current")
	correct := rapid.Bool().Draw(rt, "correct")
	if !correct {
		current = wrongPassword
	}
	pw := m.newPassword()
	unchanged := correct && rapid.Bool().Draw(rt, "unchanged")
	if unchanged {
		pw = norm.NFD.String(u.password)
	}
	set, err := m.f.svc.SetPassword(m.t.Context(), m.client(), m.principal(rt, s), access.NewSecret(current), access.NewSecret(pw))
	if !correct {
		requireErr(rt, "SetPassword with a wrong current password", err, account.ErrInvalidCredentials)
		return
	}
	if pe, ok := errors.AsType[*access.PasswordError](err); unchanged && (!ok || pe.Reason != access.PasswordUnchanged) {
		rt.Fatalf("SetPassword(%s) to its own password respelled = %v, want PasswordUnchanged", u.name, err)
	}
	if unchanged {
		return
	}
	if err != nil {
		rt.Fatalf("SetPassword(%s) = %v", u.name, err)
	}
	u.password = pw
	m.endCode(u)
	next := m.rotate(s, set.Issued.Token)
	m.endSessions(u.id, &next)
}

func (m *accountModel) stepUp(rt *rapid.T) {
	s := m.pickSession(rt, "session", nil)
	u := m.users[s.userID]
	pw := u.password
	correct := rapid.Bool().Draw(rt, "correct")
	if !correct {
		pw = wrongPassword
	}
	is, err := m.f.svc.StepUpPassword(m.t.Context(), m.client(), m.principal(rt, s), access.NewSecret(pw))
	switch {
	case !correct:
		requireErr(rt, "StepUpPassword with a wrong password", err, account.ErrInvalidCredentials)
	case err != nil:
		rt.Fatalf("StepUpPassword(%s) = %v", u.name, err)
	default:
		m.rotate(s, is.Token)
	}
}

// revokeSession ends a session from a session of its own user, and is
// refused from another user's.
func (m *accountModel) revokeSession(rt *rapid.T) {
	target := m.pickSession(rt, "target", nil)
	by := m.pickSession(rt, "by", nil)
	id := m.principal(rt, target).SessionID
	err := m.f.svc.RevokeSession(m.t.Context(), m.principal(rt, by), id)
	if by.userID != target.userID {
		requireErr(rt, "RevokeSession of another user's session", err, account.ErrNotFound)
		return
	}
	if err != nil {
		rt.Fatalf("RevokeSession(own) = %v", err)
	}
	m.sessions = slices.DeleteFunc(m.sessions, func(s modelSession) bool { return s.token.Reveal() == target.token.Reveal() })
	m.retired = append(m.retired, target)
}

func (m *accountModel) revokeOthers(rt *rapid.T) {
	s := m.pickSession(rt, "session", nil)
	if err := m.f.svc.RevokeOtherSessions(m.t.Context(), m.principal(rt, s)); err != nil {
		rt.Fatalf("RevokeOtherSessions = %v", err)
	}
	m.endSessions(s.userID, &s)
}

// updateUser flips a user's role or enabled state from an admin's session;
// an owner keeps both.
func (m *accountModel) updateUser(rt *rapid.T) {
	by := m.pickSession(rt, "by", adminSession)
	u := m.pickTarget(rt)
	var ch account.UserChange
	role, enabled := access.RoleAdmin, !u.enabled
	flipRole := rapid.Bool().Draw(rt, "flipRole")
	if flipRole {
		if u.role == access.RoleAdmin {
			role = access.RoleUser
		}
		ch.Role = &role
	} else {
		ch.Enabled = &enabled
	}
	_, err := m.f.svc.UpdateUser(m.t.Context(), m.principal(rt, by), u.id, ch)
	if u.owner {
		requireErr(rt, "UpdateUser of the owner", err, account.ErrPolicyRefused)
		return
	}
	if err != nil {
		rt.Fatalf("UpdateUser(%s, role %v, enabled %v) = %v", u.name, flipRole, !flipRole, err)
	}
	m.endCode(u)
	switch {
	case flipRole:
		u.role = role
		m.endSessions(u.id, nil)
	case !enabled:
		u.enabled = false
		m.endSessions(u.id, nil)
		m.revokeKeys(u.id)
	default:
		u.enabled = true
	}
}

func (m *accountModel) deleteUser(rt *rapid.T) {
	by := m.pickSession(rt, "by", adminSession)
	u := m.pickTarget(rt)
	err := m.f.svc.DeleteUser(m.t.Context(), m.principal(rt, by), u.id)
	if u.owner || u.id == by.userID {
		requireErr(rt, "DeleteUser of the owner or the actor itself", err, account.ErrPolicyRefused)
		return
	}
	if err != nil {
		rt.Fatalf("DeleteUser(%s) = %v", u.name, err)
	}
	m.endSessions(u.id, nil)
	m.revokeKeys(u.id)
	m.endCode(u)
	if u.password != "" {
		m.gone = append(m.gone, credentialUse{secret: access.NewSecret(u.password), name: u.name})
	}
	delete(m.users, u.id)
}

var permissionScopes = []string{scopeUsers, scopeKeys, scopeAdmin}

func drawScopes(rt *rapid.T, label string) []string {
	var out []string
	for _, s := range keyRules().Scopes {
		if rapid.Bool().Draw(rt, label+" "+s) {
			out = append(out, s)
		}
	}
	return out
}

func holdsPermission(scopes []string) bool {
	return slices.ContainsFunc(scopes, func(s string) bool { return slices.Contains(permissionScopes, s) })
}

func sameScopes(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// mintKey is an out-of-band key for a user: a permission scope only on an
// admin, and nothing for a disabled user.
func (m *accountModel) mintKey(rt *rapid.T) {
	u := m.pickUser(rt, "user", nil)
	scopes := drawScopes(rt, "scope")
	expiresIn := rapid.SampledFrom([]time.Duration{0, time.Hour, 2 * time.Hour, 3 * time.Hour}).Draw(rt, "expiresIn")
	created, err := m.f.svc.CreateAPIKey(m.t.Context(), socket, u.id, account.NewKey{Label: uniqueLabel(), Scopes: scopes, ExpiresIn: expiresIn})
	if !u.enabled || (holdsPermission(scopes) && u.role != access.RoleAdmin) {
		requireErr(rt, fmt.Sprintf("CreateAPIKey(%s, %v)", u.name, scopes), err, account.ErrPolicyRefused)
		return
	}
	if err != nil || !sameScopes(created.Key.Scopes, scopes) {
		rt.Fatalf("CreateAPIKey(%s, %v) = %v, %v", u.name, scopes, created.Key.Scopes, err)
	}
	m.keys[created.Key.ID] = &modelKey{plaintext: created.Plaintext, expires: created.Key.ExpiresAt, scopes: scopes, id: created.Key.ID, userID: u.id, lineage: []int64{created.Key.ID}}
}

func (m *accountModel) mintChild(rt *rapid.T) {
	k := m.pickKey(rt)
	scopes := drawScopes(rt, "scope")
	expiresIn := rapid.SampledFrom([]time.Duration{0, 30 * time.Minute, time.Hour, 2 * time.Hour, 3 * time.Hour}).Draw(rt, "expiresIn")
	m.mintFrom(rt, k, scopes, expiresIn)
}

// mintChain mints from a key holding the mint scope and no expiry, each
// child with its parent's scopes, until a mint is refused, so a run
// reaches a full path.
func (m *accountModel) mintChain(rt *rapid.T) {
	var roots []int64
	for _, id := range slices.Sorted(maps.Keys(m.keys)) {
		if k := m.keys[id]; slices.Contains(k.scopes, scopeKeys) && k.expires.IsZero() {
			roots = append(roots, id)
		}
	}
	if len(roots) == 0 {
		rt.Skip("no key mints without an expiry")
	}
	for k := m.keys[rapid.SampledFrom(roots).Draw(rt, "root")]; k != nil; {
		k = m.mintFrom(rt, k, k.scopes, 0)
	}
}

// mintFrom mints a child of k and returns it, or nil for the refusal the
// model expects: no mint scope on k, or a scope, expiry or depth past k's.
func (m *accountModel) mintFrom(rt *rapid.T, k *modelKey, scopes []string, expiresIn time.Duration) *modelKey {
	p, err := m.f.bearer(m.t, k.plaintext)
	if err != nil {
		rt.Fatalf("a live key does not verify: %v", err)
	}
	u := m.users[k.userID]
	outlives := !k.expires.IsZero() && (expiresIn == 0 || time.Now().Add(expiresIn).After(k.expires))
	created, err := m.f.svc.CreateAPIKey(m.t.Context(), account.As(p), k.userID, account.NewKey{Label: uniqueLabel(), Scopes: scopes, ExpiresIn: expiresIn})
	what := fmt.Sprintf("CreateAPIKey from key %d %v: %v for %v", k.id, k.scopes, scopes, expiresIn)
	switch {
	case !slices.Contains(k.scopes, scopeKeys):
		requireErr(rt, what, err, account.ErrScopeRequired)
		return nil
	case !slices.ContainsFunc(scopes, func(s string) bool { return !slices.Contains(k.scopes, s) }) && !outlives &&
		(!holdsPermission(scopes) || u.role == access.RoleAdmin) && len(k.lineage) < account.MaxKeyLineage:
	default:
		requireErr(rt, what, err, account.ErrPolicyRefused)
		return nil
	}
	if err != nil || !sameScopes(created.Key.Scopes, scopes) || !slices.Equal(created.Key.LineageIDs, append(slices.Clone(k.lineage), created.Key.ID)) {
		rt.Fatalf("%s = %+v, %v", what, created.Key, err)
	}
	child := &modelKey{plaintext: created.Plaintext, expires: created.Key.ExpiresAt, scopes: scopes, id: created.Key.ID, userID: k.userID, lineage: slices.Clone(created.Key.LineageIDs)}
	m.keys[child.id] = child
	return child
}

func (m *accountModel) rotateKey(rt *rapid.T) {
	k := m.pickKey(rt)
	rot, err := m.f.svc.RotateAPIKey(m.t.Context(), socket, k.id)
	if err != nil || rot.Key.ID != k.id || !sameScopes(rot.Key.Scopes, k.scopes) {
		rt.Fatalf("RotateAPIKey(%d) = %+v, %v", k.id, rot.Key, err)
	}
	k.old = append(k.old, k.plaintext)
	k.plaintext = rot.Plaintext
}

// applySSO stores a mode out of band: SSOOnly needs an owner holding a
// password or a live second_factor or everything admin code; it ends every
// non-owner's local sessions.
func (m *accountModel) applySSO(rt *rapid.T) {
	to := rapid.SampledFrom([]account.SSOMode{account.SSOAlongside, account.SSOForLinked, account.SSOOnly}).Draw(rt, "mode")
	err := m.f.svc.ApplySSO(m.t.Context(), socket, to)
	owner := m.owner()
	if to == account.SSOOnly && owner.password == "" && (owner.code.IsZero() || owner.codeLost == account.LostNothing) {
		if reasonOf(err) != account.ReasonOwnerNeedsBreakGlass {
			rt.Fatalf("ApplySSO(only) with an owner holding no password = %v, want owner_needs_break_glass", err)
		}
		return
	}
	if err != nil {
		rt.Fatalf("ApplySSO(%s) = %v", to, err)
	}
	for _, u := range m.users {
		switch {
		case u.owner:
		case to == account.SSOOnly:
			m.endSessions(u.id, nil)
		}
	}
	m.mode = to
}

// check compares the store with the model and holds the invariants.
func (m *accountModel) check(rt *rapid.T) {
	users, err := m.f.mem.ListUsers(m.t.Context())
	if err != nil || len(users) != len(m.users) {
		rt.Fatalf("ListUsers = %d users, %v; the model holds %d", len(users), err, len(m.users))
	}
	owners, admins := 0, 0
	stored := map[int64]access.Key{}
	for i := range users {
		su := &users[i]
		mu := m.users[su.ID]
		switch {
		case mu == nil:
			rt.Fatalf("the store holds user %d the model does not", su.ID)
		case su.Role != mu.role || su.Enabled != mu.enabled || su.Owner != mu.owner || su.PasswordHash.IsZero() != (mu.password == ""):
			rt.Fatalf("user %s = role %s, enabled %v, owner %v, password %v; the model holds %+v", su.Username, su.Role, su.Enabled, su.Owner, !su.PasswordHash.IsZero(), *mu)
		case su.Owner && (!su.Enabled || su.Role != access.RoleAdmin):
			rt.Fatalf("the owner %s is not an enabled admin", su.Username)
		}
		if su.Owner {
			owners++
		}
		if su.Enabled && su.Role == access.RoleAdmin {
			admins++
		}
		m.checkRecords(rt, su, mu)
		keys, keyErr := m.f.mem.ListAPIKeysByUserID(m.t.Context(), su.ID)
		if keyErr != nil {
			rt.Fatalf("ListAPIKeysByUserID: %v", keyErr)
		}
		for _, k := range keys {
			stored[k.ID] = k
		}
	}
	if owners != 1 || admins == 0 {
		rt.Fatalf("owners = %d, enabled admins = %d; want one owner and an admin", owners, admins)
	}
	m.checkSessions(rt)
	m.checkKeys(rt, stored)
}

// checkRecords holds u's live admin code, as the code table keeps it, and
// its sessions as stored against the model's.
func (m *accountModel) checkRecords(rt *rapid.T, su *access.User, mu *modelUser) {
	if !mu.code.IsZero() {
		want, _ := admincode.Parse(mu.code.Reveal())
		if digest, lost, link, ok := account.LiveAdminCode(m.f.svc, su.ID); !ok || digest != want || lost != mu.codeLost || link != mu.codeLink {
			rt.Fatalf("user %s's code in the table: held %t, %s, link %t; the model holds %s, link %t", su.Username, ok, lost, link, mu.codeLost, mu.codeLink)
		}
	}
	sessions, err := m.f.mem.SessionsByUserID(m.t.Context(), su.ID)
	if err != nil || len(sessions) != len(m.sessionsWhere(func(s modelSession, _ *modelUser) bool { return s.userID == su.ID })) {
		rt.Fatalf("user %s holds %d sessions, %v; the model holds %d", su.Username, len(sessions), err, len(m.sessionsWhere(func(s modelSession, _ *modelUser) bool { return s.userID == su.ID })))
	}
	if !su.Enabled && len(sessions) > 0 {
		rt.Fatalf("disabled user %s holds %d sessions", su.Username, len(sessions))
	}
}

// checkSessions verifies every live session and refuses every ended one.
func (m *accountModel) checkSessions(rt *rapid.T) {
	for _, s := range m.sessions {
		if p := m.principal(rt, s); p.User == nil || p.User.ID != s.userID || !p.Secure {
			rt.Fatalf("session of user %d verified as %+v", s.userID, p)
		}
	}
	for _, s := range m.retired {
		if _, err := m.authenticate(s); err == nil {
			rt.Fatalf("an ended session of user %d still verifies", s.userID)
		}
	}
}

// checkKeys holds the stored keys against the model's, every live secret
// verifying and every revoked one refused, and each child inside its
// parent's scopes and expiry.
func (m *accountModel) checkKeys(rt *rapid.T, stored map[int64]access.Key) {
	if !slices.Equal(slices.Sorted(maps.Keys(stored)), slices.Sorted(maps.Keys(m.keys))) {
		rt.Fatalf("stored keys %v, the model holds %v", slices.Sorted(maps.Keys(stored)), slices.Sorted(maps.Keys(m.keys)))
	}
	for _, k := range stored {
		if k.ParentKeyID() == 0 {
			continue
		}
		parent, ok := stored[k.ParentKeyID()]
		switch {
		case !ok || !slices.Equal(parent.LineageIDs, k.LineageIDs[:len(k.LineageIDs)-1]):
			rt.Fatalf("key %d outlives its parent %v", k.ID, k.LineageIDs)
		case slices.ContainsFunc(k.Scopes, func(s string) bool { return !slices.Contains(parent.Scopes, s) }):
			rt.Fatalf("key %d holds %v, outside its parent's %v", k.ID, k.Scopes, parent.Scopes)
		case !parent.ExpiresAt.IsZero() && (k.ExpiresAt.IsZero() || k.ExpiresAt.After(parent.ExpiresAt)):
			rt.Fatalf("key %d expires at %v, after its parent's %v", k.ID, k.ExpiresAt, parent.ExpiresAt)
		}
	}
	for _, k := range m.keys {
		if p, err := m.f.bearer(m.t, k.plaintext); err != nil || p.KeyID != k.id {
			rt.Fatalf("key %d's current secret = %+v, %v", k.id, p, err)
		}
	}
	for _, sec := range m.revoked {
		if _, err := m.f.bearer(m.t, sec); err == nil {
			rt.Fatal("a revoked key's secret still verifies")
		}
	}
}
