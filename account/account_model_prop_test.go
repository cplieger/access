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
	"github.com/cplieger/access/ratelimit"
	"golang.org/x/text/unicode/norm"
	"pgregory.net/rapid"
)

// TestAccountModel runs random sequences of account operations against a
// model of what each commits, and checks the store against it after every
// step: one enabled owner and an enabled admin, no spent or cancelled
// temporary password that redeems, no session of a disabled, deleted or
// re-roled user that verifies (OWASP ASVS 5.0 requirement 7.4.2), keys
// inside their parent's rights and expiry (RFC 6749 §6).
func TestAccountModel(t *testing.T) {
	t.Parallel()
	rig := rigFor(t, "subject-y")
	rapid.Check(t, func(rt *rapid.T) {
		m := newAccountModel(t, rt, rig)
		defer m.close()
		rt.Repeat(map[string]func(*rapid.T){
			"createUser":    m.createUser,
			"signIn":        m.signIn,
			"issueTemp":     m.issueTemp,
			"redeemTemp":    m.redeemTemp,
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
	temp     access.Secret // the live temporary password; zero for none
	name     string
	password string // "" holds none
	rights   []string
	id       int64
	enabled  bool
	owner    bool
	// tempDormant is the record's Dormant: issued while the mode kept the
	// user's local methods dormant.
	tempDormant bool
}

type modelSession struct {
	token  access.Secret
	userID int64
}

type modelKey struct {
	plaintext access.Secret
	expires   time.Time
	old       []access.Secret // superseded secrets, which a revoke ends too
	rights    []string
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
	spent    []credentialUse // temporary passwords spent, burned, replaced, withdrawn or deleted
	gone     []credentialUse // deleted users' last passwords
	mode     account.SSOMode
	n        int
}

// newAccountModel is a Service with the key rights,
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
	in, err := completed(m.f.svc.SetupWithPassword(m.t.Context(), localClient, account.SetupPassword{Username: "owner@home", Password: access.NewSecret(pw)}))
	if err != nil {
		rt.Fatalf("SetupWithPassword = %v", err)
	}
	m.users[in.User.ID] = &modelUser{name: "owner@home", password: pw, rights: slices.Clone(in.User.Rights), id: in.User.ID, enabled: true, owner: true}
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
	return u.enabled && u.manages()
}

// manages reports whether u manages the others.
func (u *modelUser) manages() bool { return u.owner || slices.Contains(u.rights, access.RightUsers) }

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
	m.spent = append(m.spent, credentialUse{secret: u.temp, name: u.name})
	u.temp, u.tempDormant = access.Secret{}, false
}

// spendGiven withdraws what somebody who managed users may have given: each
// unused temporary password of a user who manages nobody.
func (m *accountModel) spendGiven() {
	for _, id := range slices.Sorted(maps.Keys(m.users)) {
		if u := m.users[id]; !u.manages() && !u.temp.IsZero() && !u.tempDormant {
			m.spend(u)
		}
	}
}

func requireErr(rt *rapid.T, what string, err, want error) {
	if !errors.Is(err, want) {
		rt.Fatalf("%s = %v, want %v", what, err, want)
	}
}

func (m *accountModel) createUser(rt *rapid.T) {
	rights := rapid.SampledFrom([][]string{userRights, adminRights}).Draw(rt, "rights")
	var pw string
	if rapid.Bool().Draw(rt, "withPassword") {
		pw = m.newPassword()
	}
	actor, refused := socket, false
	if admins := m.sessionsWhere(adminSession); len(admins) > 0 && rapid.Bool().Draw(rt, "bySession") {
		s := rapid.SampledFrom(admins).Draw(rt, "admin")
		actor = account.As(m.principal(rt, s))
		refused = !m.users[s.userID].owner && slices.Contains(rights, access.RightUsers) // only an owner gives users
	}
	name := fmt.Sprintf("user%d@home", m.next())
	u, err := m.f.svc.CreateUser(m.t.Context(), actor, account.NewUser{Username: name, Rights: rights})
	if refused {
		requireErr(rt, "CreateUser with users by somebody who is no owner", err, account.ErrPolicyRefused)
		return
	}
	if err != nil {
		rt.Fatalf("CreateUser(%s, %s) = %v", name, rights, err)
	}
	if pw != "" {
		givePassword(m.t, m.f.mem, modelHasher{}, u, pw)
	}
	m.users[u.ID] = &modelUser{name: name, password: pw, rights: rights, id: u.ID, enabled: true}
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
	if u == nil || !u.enabled || u.password == "" || pw != u.password || !u.temp.IsZero() || m.dormant(u) {
		requireErr(rt, "PasswordLogin("+target.name+")", err, account.ErrInvalidCredentials)
		return
	}
	in, err := completed(out, err)
	if err != nil || in.User.ID != u.id {
		rt.Fatalf("PasswordLogin(%s) = %+v, %v; want a session", u.name, in.Session, err)
	}
	m.sessions = append(m.sessions, modelSession{token: in.Token, userID: u.id})
}

// issueTemp is an out-of-band temporary password for an enabled user.
func (m *accountModel) issueTemp(rt *rapid.T) {
	u := m.pickUser(rt, "target", func(u *modelUser) bool { return u.enabled })
	keep := rapid.Bool().Draw(rt, "keepKeys")
	issued, err := m.f.svc.SetTemporaryPassword(m.t.Context(), socket, u.id, account.TemporaryPasswordOptions{KeepKeys: keep})
	dormant := m.dormant(u)
	if err != nil || issued.Dormant != dormant {
		rt.Fatalf("SetTemporaryPassword(%s) = dormant %v, %v; want dormant %v", u.name, issued.Dormant, err, dormant)
	}
	if !u.temp.IsZero() {
		m.spend(u)
	}
	u.temp, u.tempDormant = issued.Password, dormant
	if !dormant {
		u.password = ""
	}
	m.endSessions(u.id, nil)
	if !keep {
		m.revokeKeys(u.id)
		if u.manages() {
			m.spendGiven()
		}
	}
}

// redeemTemp signs in with a live temporary password, and chooses a new
// password when the step allows it.
func (m *accountModel) redeemTemp(rt *rapid.T) {
	u := m.pickUser(rt, "holder", func(u *modelUser) bool { return !u.temp.IsZero() })
	c := m.client()
	out, err := m.f.svc.PasswordLogin(m.t.Context(), c, account.Credentials{Username: u.name, Password: u.temp})
	what := fmt.Sprintf("PasswordLogin(%s, its temporary password)", u.name)
	switch {
	case !u.enabled, m.dormant(u):
		requireErr(rt, what, err, account.ErrInvalidCredentials)
		return
	case err != nil || out.Pending == nil || out.Pending.Next != account.NextSetCredential:
		rt.Fatalf("%s = %+v, %v; want a set_credential ticket", what, out.Pending, err)
	}
	m.spend(u)
	if !rapid.Bool().Draw(rt, "complete") {
		return
	}
	pw := m.newPassword()
	set, err := m.f.svc.SetCredentialPassword(m.t.Context(), c, out.Pending.Ticket, access.NewSecret(pw))
	if err != nil || set.CredentialSet == nil {
		rt.Fatalf("SetCredentialPassword(%s) = %+v, %v; want the credential set with no session", u.name, set, err)
	}
	u.password = pw
}

// replaySpent presents a temporary password already spent, burned,
// replaced, withdrawn or deleted.
func (m *accountModel) replaySpent(rt *rapid.T) {
	if len(m.spent) == 0 {
		rt.Skip("nothing spent")
	}
	use := rapid.SampledFrom(m.spent).Draw(rt, "spent")
	_, err := m.f.svc.PasswordLogin(m.t.Context(), m.client(), account.Credentials{Username: use.name, Password: use.secret})
	requireErr(rt, "a spent temporary password of "+use.name, err, account.ErrInvalidCredentials)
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

// updateUser flips a user's rights or enabled state from an admin's session;
// an owner keeps both.
func (m *accountModel) updateUser(rt *rapid.T) {
	by := m.pickSession(rt, "by", adminSession)
	u := m.pickTarget(rt)
	var ch account.UserChange
	rights, enabled := adminRights, !u.enabled
	flipRights := rapid.Bool().Draw(rt, "flipRights")
	if flipRights {
		if u.manages() {
			rights = userRights
		}
		ch.Rights = &rights
	} else {
		ch.Enabled = &enabled
	}
	_, err := m.f.svc.UpdateUser(m.t.Context(), m.principal(rt, by), u.id, ch)
	if u.owner || !m.users[by.userID].owner && (u.manages() || flipRights) {
		requireErr(rt, "UpdateUser of the owner, or by another of somebody's users right", err, account.ErrPolicyRefused)
		return
	}
	if err != nil {
		rt.Fatalf("UpdateUser(%s, rights %v, enabled %v) = %v", u.name, flipRights, !flipRights, err)
	}
	switch {
	case flipRights:
		u.rights = rights
		m.endSessions(u.id, nil)
		switch {
		case !u.manages():
			m.spendGiven()
		case !u.temp.IsZero() && !u.tempDormant:
			m.spend(u)
		}
	case !enabled:
		u.enabled = false
		m.endSessions(u.id, nil)
		m.revokeKeys(u.id)
		if u.manages() {
			m.spendGiven()
		}
	default:
		u.enabled = true
	}
}

func (m *accountModel) deleteUser(rt *rapid.T) {
	by := m.pickSession(rt, "by", adminSession)
	u := m.pickTarget(rt)
	err := m.f.svc.DeleteUser(m.t.Context(), m.principal(rt, by), u.id)
	if u.owner || u.id == by.userID || !m.users[by.userID].owner && u.manages() {
		requireErr(rt, "DeleteUser of the owner, the actor itself or another manager", err, account.ErrPolicyRefused)
		return
	}
	if err != nil {
		rt.Fatalf("DeleteUser(%s) = %v", u.name, err)
	}
	m.endSessions(u.id, nil)
	m.revokeKeys(u.id)
	if !u.temp.IsZero() {
		m.spend(u)
	}
	if u.password != "" {
		m.gone = append(m.gone, credentialUse{secret: access.NewSecret(u.password), name: u.name})
	}
	delete(m.users, u.id)
	if u.manages() {
		m.spendGiven()
	}
}

func drawRights(rt *rapid.T, label string) []string {
	var out []string
	for _, s := range adminRights {
		if rapid.Bool().Draw(rt, label+" "+s) {
			out = append(out, s)
		}
	}
	return out
}

// within reports whether has holds every one of rights.
func within(rights, has []string) bool {
	return !slices.ContainsFunc(rights, func(s string) bool { return !slices.Contains(has, s) })
}

func sameRights(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// mintKey is an out-of-band key for a user: at least one right, none its user
// lacks, and nothing for a disabled user.
func (m *accountModel) mintKey(rt *rapid.T) {
	u := m.pickUser(rt, "user", nil)
	rights := drawRights(rt, "right")
	expiresIn := rapid.SampledFrom([]time.Duration{0, time.Hour, 2 * time.Hour, 3 * time.Hour}).Draw(rt, "expiresIn")
	created, err := m.f.svc.CreateAPIKey(m.t.Context(), socket, u.id, account.NewKey{Label: uniqueLabel(), Rights: rights, ExpiresIn: expiresIn})
	if len(rights) == 0 {
		requireErr(rt, "CreateAPIKey without a right", err, account.ErrNoRights)
		return
	}
	if !u.enabled || !within(rights, u.rights) {
		requireErr(rt, fmt.Sprintf("CreateAPIKey(%s, %v)", u.name, rights), err, account.ErrPolicyRefused)
		return
	}
	if err != nil || !sameRights(created.Key.Rights, rights) {
		rt.Fatalf("CreateAPIKey(%s, %v) = %v, %v", u.name, rights, created.Key.Rights, err)
	}
	m.keys[created.Key.ID] = &modelKey{plaintext: created.Plaintext, expires: created.Key.ExpiresAt, rights: rights, id: created.Key.ID, userID: u.id, lineage: []int64{created.Key.ID}}
}

func (m *accountModel) mintChild(rt *rapid.T) {
	k := m.pickKey(rt)
	rights := drawRights(rt, "right")
	expiresIn := rapid.SampledFrom([]time.Duration{0, 30 * time.Minute, time.Hour, 2 * time.Hour, 3 * time.Hour}).Draw(rt, "expiresIn")
	m.mintFrom(rt, k, rights, expiresIn)
}

// mintChain mints from a key holding the mint right and no expiry, each
// child with its parent's rights, until a mint is refused, so a run
// reaches a full path.
func (m *accountModel) mintChain(rt *rapid.T) {
	var roots []int64
	for _, id := range slices.Sorted(maps.Keys(m.keys)) {
		if k := m.keys[id]; slices.Contains(k.rights, access.RightAPIKeys) && k.expires.IsZero() {
			roots = append(roots, id)
		}
	}
	if len(roots) == 0 {
		rt.Skip("no key mints without an expiry")
	}
	for k := m.keys[rapid.SampledFrom(roots).Draw(rt, "root@home")]; k != nil; {
		k = m.mintFrom(rt, k, k.rights, 0)
	}
}

// mintFrom mints a child of k and returns it, or nil for the refusal the
// model expects: no mint right on k, or a right, expiry or depth past k's.
func (m *accountModel) mintFrom(rt *rapid.T, k *modelKey, rights []string, expiresIn time.Duration) *modelKey {
	p, err := m.f.bearer(m.t, k.plaintext)
	if err != nil {
		rt.Fatalf("a live key does not verify: %v", err)
	}
	u := m.users[k.userID]
	outlives := !k.expires.IsZero() && (expiresIn == 0 || time.Now().Add(expiresIn).After(k.expires))
	created, err := m.f.svc.CreateAPIKey(m.t.Context(), account.As(p), k.userID, account.NewKey{Label: uniqueLabel(), Rights: rights, ExpiresIn: expiresIn})
	what := fmt.Sprintf("CreateAPIKey from key %d %v: %v for %v", k.id, k.rights, rights, expiresIn)
	switch {
	case !slices.Contains(k.rights, access.RightAPIKeys):
		requireErr(rt, what, err, account.ErrRightRequired)
		return nil
	case len(rights) == 0:
		requireErr(rt, what, err, account.ErrNoRights)
		return nil
	case within(rights, k.rights) && !outlives && within(rights, u.rights) && len(k.lineage) < account.MaxKeyLineage:
	default:
		requireErr(rt, what, err, account.ErrPolicyRefused)
		return nil
	}
	if err != nil || !sameRights(created.Key.Rights, rights) || !slices.Equal(created.Key.LineageIDs, append(slices.Clone(k.lineage), created.Key.ID)) {
		rt.Fatalf("%s = %+v, %v", what, created.Key, err)
	}
	child := &modelKey{plaintext: created.Plaintext, expires: created.Key.ExpiresAt, rights: rights, id: created.Key.ID, userID: k.userID, lineage: slices.Clone(created.Key.LineageIDs)}
	m.keys[child.id] = child
	return child
}

func (m *accountModel) rotateKey(rt *rapid.T) {
	k := m.pickKey(rt)
	rot, err := m.f.svc.RotateAPIKey(m.t.Context(), socket, k.id)
	if err != nil || rot.Key.ID != k.id || !sameRights(rot.Key.Rights, k.rights) {
		rt.Fatalf("RotateAPIKey(%d) = %+v, %v", k.id, rot.Key, err)
	}
	k.old = append(k.old, k.plaintext)
	k.plaintext = rot.Plaintext
}

// applySSO stores a mode out of band: SSOOnly needs an owner holding a
// password or a live temporary password; it ends every non-owner's local
// sessions, and leaving it withdraws each dormant temporary password.
func (m *accountModel) applySSO(rt *rapid.T) {
	to := rapid.SampledFrom([]account.SSOMode{account.SSOAlongside, account.SSOForLinked, account.SSOOnly}).Draw(rt, "mode")
	err := m.f.svc.ApplySSO(m.t.Context(), socket, to)
	if to == account.SSOOnly && m.owner().password == "" && m.owner().temp.IsZero() {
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
		case m.mode == account.SSOOnly && u.tempDormant:
			m.spend(u)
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
		case !slices.Equal(su.Rights, mu.rights) || su.Enabled != mu.enabled || su.Owner != mu.owner || su.PasswordHash.IsZero() != (mu.password == ""):
			rt.Fatalf("user %s = rights %s, enabled %v, owner %v, password %v; the model holds %+v", su.Username, su.Rights, su.Enabled, su.Owner, !su.PasswordHash.IsZero(), *mu)
		case su.Owner && (!su.Enabled || !su.May(access.RightUsers)):
			rt.Fatalf("the owner %s is not an enabled admin", su.Username)
		}
		if su.Owner {
			owners++
		}
		if su.Enabled && su.May(access.RightUsers) {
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

// checkRecords holds u's temporary password and sessions as stored against
// the model's.
func (m *accountModel) checkRecords(rt *rapid.T, su *access.User, mu *modelUser) {
	rec, found, err := m.f.mem.TemporaryPasswordByUserID(m.t.Context(), su.ID)
	if err != nil || found != !mu.temp.IsZero() || (found && rec.Dormant != mu.tempDormant) {
		rt.Fatalf("user %s's temporary password: stored %v (dormant %v), %v; the model holds %v (dormant %v)", su.Username, found, rec.Dormant, err, !mu.temp.IsZero(), mu.tempDormant)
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
// parent's rights and expiry.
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
		case slices.ContainsFunc(k.Rights, func(s string) bool { return !slices.Contains(parent.Rights, s) }):
			rt.Fatalf("key %d holds %v, outside its parent's %v", k.ID, k.Rights, parent.Rights)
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
