// Package accesstest supports tests of access and its stores: [MemStore] is an
// in-memory [account.Store] for consumer tests, not for production,
// [Direct] reaches any store's Tx methods one call at a time, and
// [StoreContract] runs account's store contract against any store. Its
// conformance directory holds access's own conformance suite, run through
// the Go call and the mounted handler under both policies; the browser
// client runs its cases, testdata/conformance/cases.json, against the same
// handler.
package accesstest

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/jsonx"
)

// maxID is the largest ID a JSON number keeps exactly (rule 17).
const maxID = jsonx.MaxSafeInteger

var (
	errHashTaken        = errors.New("accesstest: hash already stored")
	errSessionIDTaken   = errors.New("accesstest: session ID already stored")
	errHandleTaken      = errors.New("accesstest: WebAuthn handle already stored")
	errNoHash           = errors.New("accesstest: record has no hash")
	errNoSessionID      = errors.New("accesstest: session has no ID")
	errNoBrowserID      = errors.New("accesstest: browser has no ID")
	errBrowserIDTaken   = errors.New("accesstest: browser ID taken")
	errNoTokenID        = errors.New("accesstest: token has no ID")
	errTokenIDTaken     = errors.New("accesstest: token ID already stored")
	errNoCredentialID   = errors.New("accesstest: passkey has no credential ID")
	errRotationIdentity = errors.New("accesstest: rotation changes the session's ID or user")
	errIDsExhausted     = errors.New("accesstest: IDs exhausted")
	errLimit            = errors.New("accesstest: limit below 1")
	errTimeouts         = errors.New("accesstest: cleanup timeouts not positive")
	errLogClass         = errors.New("accesstest: log entry of no LogClasses class")
	errLogLimit         = errors.New("accesstest: log limit below 1")
	errLogCriterion     = errors.New("accesstest: log prune needs exactly one of a positive Keep and a non-zero Before")
	errReadOnly         = errors.New("accesstest: write inside View")
)

// MemStore is an in-memory [account.Store]. Every read returns a deep copy
// and every write stores one. Writers serialise on a mutex and publish a
// copied state through an atomic pointer, so a read takes no lock and never
// waits on a write. Construct it with [NewMemStore].
type MemStore struct {
	snap atomic.Pointer[state]
	mu   sync.Mutex
}

var _ account.Store = (*MemStore)(nil)

// NewMemStore returns a new empty MemStore.
func NewMemStore() *MemStore {
	m := &MemStore{}
	m.snap.Store(&state{
		epoch:      rand.Text(),
		history:    rand.Text(),
		users:      map[int64]access.User{},
		usernames:  map[string]int64{},
		oidc:       map[access.OIDCIdentity]int64{},
		handles:    map[string]int64{},
		sessions:   map[access.HashKey]access.Session{},
		sessionIDs: map[string]access.HashKey{},
		browsers:   map[string]access.Browser{},
		passkeys:   map[int64]access.PasskeyCredential{},
		credIDs:    map[string]int64{},
		keys:       map[int64]access.Key{},
		keyHashes:  map[access.HashKey]int64{},
		tokens:     map[access.HashKey]access.OneTimeToken{},
		totp:       map[int64]access.TOTP{},
		recovery:   map[int64]access.RecoveryCode{},
		temporary:  map[int64]access.TemporaryPassword{},
		checks:     map[int64]account.ProviderCheck{},
		failures:   map[account.FailureRef]account.FailureCount{},
		log:        map[account.LogClass]classLog{},
	})
	return m
}

// state is one published snapshot. A record stored in it is never changed
// in place: a write replaces the whole value in a cloned map, so a reader
// of an older snapshot never sees a write.
type state struct {
	users      map[int64]access.User
	usernames  map[string]int64
	oidc       map[access.OIDCIdentity]int64
	handles    map[string]int64 // string(WebAuthnHandle)
	sessions   map[access.HashKey]access.Session
	sessionIDs map[string]access.HashKey
	browsers   map[string]access.Browser // by ID
	passkeys   map[int64]access.PasskeyCredential
	credIDs    map[string]int64 // string(CredentialID)
	keys       map[int64]access.Key
	keyHashes  map[access.HashKey]int64
	tokens     map[access.HashKey]access.OneTimeToken
	totp       map[int64]access.TOTP // by UserID, as are recovery, temporary and checks
	recovery   map[int64]access.RecoveryCode
	temporary  map[int64]access.TemporaryPassword
	checks     map[int64]account.ProviderCheck
	failures   map[account.FailureRef]account.FailureCount
	log        map[account.LogClass]classLog
	policy     account.SessionPolicy
	factorOff  account.FactorOff
	ssoMode    account.SSOMode
	ssoSet     bool
	policySet  bool
	// The high-water marks of rules 17 and 22: a delete or a prune never
	// lowers them, and a rolled-back Update discards its copy, so no ID or
	// Seq is ever handed out twice.
	lastUser, lastPasskey, lastKey int64
	lastLog                        uint64
	epoch, history                 string // LogHead's
}

// classLog is one class's entries in ascending Seq and its Keep evictions.
type classLog struct {
	entries []account.LogEntry
	evicted uint64
}

func (s *state) clone() *state {
	c := *s
	c.users = maps.Clone(s.users)
	c.usernames = maps.Clone(s.usernames)
	c.oidc = maps.Clone(s.oidc)
	c.handles = maps.Clone(s.handles)
	c.sessions = maps.Clone(s.sessions)
	c.sessionIDs = maps.Clone(s.sessionIDs)
	c.browsers = maps.Clone(s.browsers)
	c.passkeys = maps.Clone(s.passkeys)
	c.credIDs = maps.Clone(s.credIDs)
	c.keys = maps.Clone(s.keys)
	c.keyHashes = maps.Clone(s.keyHashes)
	c.tokens = maps.Clone(s.tokens)
	c.totp = maps.Clone(s.totp)
	c.recovery = maps.Clone(s.recovery)
	c.temporary = maps.Clone(s.temporary)
	c.checks = maps.Clone(s.checks)
	c.failures = maps.Clone(s.failures)
	c.log = make(map[account.LogClass]classLog, len(s.log))
	for class, l := range s.log {
		c.log[class] = classLog{entries: slices.Clone(l.entries), evicted: l.evicted}
	}
	return &c
}

func nextID(last *int64) (int64, error) {
	if *last >= maxID {
		return 0, errIDsExhausted
	}
	*last++
	return *last, nil
}

// view is a read on the published snapshot.
func (m *MemStore) view() *memTx { return &memTx{s: m.snap.Load()} }

// write runs fn on a private copy of the snapshot under the writer mutex and
// publishes the copy when fn changed it without error. A panic in fn
// publishes nothing and propagates.
func (m *MemStore) write(fn func(tx *memTx) (changed bool, err error)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tx := &memTx{s: m.snap.Load().clone()}
	changed, err := fn(tx)
	if err != nil || !changed {
		return err
	}
	m.snap.Store(tx.s)
	return nil
}

// Update runs fn on a private copy of the store and publishes it when fn
// returns nil; an error or a panic publishes nothing.
func (m *MemStore) Update(_ context.Context, fn func(tx account.Tx) error) error {
	return m.write(func(tx *memTx) (bool, error) { return true, fn(tx) })
}

// View runs fn on the published snapshot through a tx whose every write
// returns an error and changes nothing.
func (m *MemStore) View(_ context.Context, fn func(tx account.Tx) error) error {
	return fn(readTx{m.view()})
}

// memTx implements [account.Tx] over one state: the published snapshot for
// a read, a private copy for a write.
type memTx struct{ s *state }

var _ account.Tx = (*memTx)(nil)

// --- Users ---

// claims reports the first uniqueness rule u breaks against every other user.
func (t *memTx) claims(u *access.User) error {
	if id, ok := t.s.usernames[u.Username]; ok && id != u.ID {
		return account.ErrUsernameTaken
	}
	if !u.OIDC.IsZero() {
		if id, ok := t.s.oidc[u.OIDC]; ok && id != u.ID {
			return account.ErrOIDCIdentityTaken
		}
	}
	if len(u.WebAuthnHandle) > 0 {
		if id, ok := t.s.handles[string(u.WebAuthnHandle)]; ok && id != u.ID {
			return errHandleTaken
		}
	}
	return nil
}

func (t *memTx) unindexUser(id int64) {
	old, ok := t.s.users[id]
	if !ok {
		return
	}
	delete(t.s.usernames, old.Username)
	if !old.OIDC.IsZero() {
		delete(t.s.oidc, old.OIDC)
	}
	if len(old.WebAuthnHandle) > 0 {
		delete(t.s.handles, string(old.WebAuthnHandle))
	}
	delete(t.s.users, id)
}

func (t *memTx) putUser(u *access.User) {
	t.unindexUser(u.ID)
	t.s.users[u.ID] = *u.Clone()
	t.s.usernames[u.Username] = u.ID
	if !u.OIDC.IsZero() {
		t.s.oidc[u.OIDC] = u.ID
	}
	if len(u.WebAuthnHandle) > 0 {
		t.s.handles[string(u.WebAuthnHandle)] = u.ID
	}
}

func (t *memTx) CreateUser(_ context.Context, user *access.User) error {
	cp := user.Clone()
	cp.ID = 0
	if err := t.claims(cp); err != nil {
		return err
	}
	id, err := nextID(&t.s.lastUser)
	if err != nil {
		return err
	}
	cp.ID = id
	t.putUser(cp)
	user.ID = id
	return nil
}

func (t *memTx) userBy(id int64, ok bool) (*access.User, bool, error) {
	if !ok {
		return nil, false, nil
	}
	u, ok := t.s.users[id]
	if !ok {
		return nil, false, nil
	}
	return u.Clone(), true, nil
}

func (t *memTx) UserByID(_ context.Context, id int64) (*access.User, bool, error) {
	return t.userBy(id, true)
}

func (t *memTx) UserByUsername(_ context.Context, canonical string) (*access.User, bool, error) {
	id, ok := t.s.usernames[canonical]
	return t.userBy(id, ok)
}

func (t *memTx) UserByOIDC(_ context.Context, ident access.OIDCIdentity) (*access.User, bool, error) {
	id, ok := t.s.oidc[ident]
	return t.userBy(id, ok && !ident.IsZero())
}

func (t *memTx) UserByWebAuthnHandle(_ context.Context, handle []byte) (*access.User, bool, error) {
	id, ok := t.s.handles[string(handle)]
	return t.userBy(id, ok && len(handle) > 0)
}

func (t *memTx) ListUsers(context.Context) ([]access.User, error) {
	out := make([]access.User, 0, len(t.s.users))
	for _, id := range slices.Sorted(maps.Keys(t.s.users)) {
		out = append(out, *new(t.s.users[id]).Clone())
	}
	return out, nil
}

func (t *memTx) UpdateUser(_ context.Context, user *access.User) error {
	if _, ok := t.s.users[user.ID]; !ok {
		return account.ErrNotFound
	}
	if err := t.claims(user); err != nil {
		return err
	}
	t.putUser(user)
	return nil
}

func (t *memTx) DeleteUser(_ context.Context, id int64) error {
	if _, ok := t.s.users[id]; !ok {
		return account.ErrNotFound
	}
	t.unindexUser(id)
	t.deleteUserSessions(id, "")
	t.deleteUserBrowsers(id)
	t.deleteUserPasskeys(id)
	t.deleteUserKeys(id)
	delete(t.s.totp, id)
	delete(t.s.recovery, id)
	delete(t.s.temporary, id)
	delete(t.s.checks, id)
	return nil
}

func (t *memTx) UserCount(context.Context) (int, error) { return len(t.s.users), nil }

func (t *memTx) UsersWaiting(_ context.Context, limit int) ([]access.User, error) {
	if limit < 1 {
		return nil, errLimit
	}
	var ids []int64
	for id := range t.s.users {
		if t.s.users[id].WaitingApproval {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b int64) int {
		return cmp.Or(t.s.users[a].CreatedAt.Compare(t.s.users[b].CreatedAt), cmp.Compare(a, b))
	})
	out := make([]access.User, 0, min(limit, len(ids)))
	for _, id := range ids[:min(limit, len(ids))] {
		out = append(out, *new(t.s.users[id]).Clone())
	}
	return out, nil
}

// --- Sessions ---

func (t *memTx) CreateSession(_ context.Context, sess *access.Session) error {
	switch {
	case sess.TokenHash.IsZero():
		return errNoHash
	case sess.ID == "":
		return errNoSessionID
	}
	key := sess.TokenHash.Key()
	if _, ok := t.s.sessions[key]; ok {
		return errHashTaken
	}
	if _, ok := t.s.sessionIDs[sess.ID]; ok {
		return errSessionIDTaken
	}
	t.s.sessions[key] = *sess
	t.s.sessionIDs[sess.ID] = key
	return nil
}

func (t *memTx) SessionByHash(_ context.Context, tokenHash access.Hash) (*access.Session, bool, error) {
	s, ok := t.s.sessions[tokenHash.Key()]
	if !ok {
		return nil, false, nil
	}
	return &s, true, nil
}

func (t *memTx) SessionsByUserID(_ context.Context, userID int64) ([]access.Session, error) {
	out := []access.Session{}
	for key := range t.s.sessions {
		if s := t.s.sessions[key]; s.UserID == userID {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b access.Session) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

func (t *memTx) UpdateSessionActivity(_ context.Context, tokenHash access.Hash, act access.SessionActivity) error {
	key := tokenHash.Key()
	if s, ok := t.s.sessions[key]; ok && act.At.After(s.LastActivity) {
		s.LastActivity, s.LastIP = act.At, act.IP
		t.s.sessions[key] = s
	}
	return nil
}

// owned returns the hash key of ref's session when ref names a session of
// ref.UserID.
func (t *memTx) owned(ref access.SessionRef) (access.HashKey, bool) {
	key, ok := t.s.sessionIDs[ref.ID]
	if !ok || ref.UserID == 0 || t.s.sessions[key].UserID != ref.UserID {
		return access.HashKey{}, false
	}
	return key, true
}

func (t *memTx) SettleSession(_ context.Context, tokenHash, renewal access.Hash, until time.Time) error {
	key := tokenHash.Key()
	if s, ok := t.s.sessions[key]; ok && s.Renewal.Equal(renewal) && !s.RenewedAt.IsZero() && s.PreviousUntil.IsZero() {
		s.PreviousUntil = until
		t.s.sessions[key] = s
	}
	return nil
}

func (t *memTx) RotateSession(_ context.Context, rot account.Rotation) error {
	key, ok := t.owned(access.SessionRef{ID: rot.ID, UserID: rot.UserID})
	if !ok {
		return account.ErrNotFound
	}
	cur := t.s.sessions[key]
	if !rot.ExpectHash.IsZero() && !rot.ExpectHash.Equal(cur.TokenHash) {
		return account.ErrNotFound
	}
	next := rot.Next
	switch {
	case next.ID != rot.ID || next.UserID != rot.UserID:
		return errRotationIdentity
	case next.TokenHash.IsZero():
		return errNoHash
	}
	nextKey := next.TokenHash.Key()
	if _, taken := t.s.sessions[nextKey]; taken && nextKey != key {
		return errHashTaken
	}
	if cur.LastActivity.After(next.LastActivity) {
		next.LastActivity, next.LastIP = cur.LastActivity, cur.LastIP
	}
	delete(t.s.sessions, key)
	t.s.sessions[nextKey] = next
	t.s.sessionIDs[next.ID] = nextKey
	return nil
}

func (t *memTx) UpdateSessionLabel(_ context.Context, ref access.SessionRef, label string) error {
	key, ok := t.owned(ref)
	if !ok {
		return account.ErrNotFound
	}
	s := t.s.sessions[key]
	s.Label = label
	t.s.sessions[key] = s
	return nil
}

func (t *memTx) has(key access.HashKey) bool {
	_, ok := t.s.sessions[key]
	return ok
}

func (t *memTx) deleteSession(key access.HashKey) {
	delete(t.s.sessionIDs, t.s.sessions[key].ID)
	delete(t.s.sessions, key)
}

func (t *memTx) DeleteSession(_ context.Context, ref access.SessionRef) error {
	key, ok := t.owned(ref)
	if !ok {
		return account.ErrNotFound
	}
	t.deleteSession(key)
	return nil
}

func (t *memTx) DeleteSessionByHash(_ context.Context, tokenHash access.Hash) error {
	if key := tokenHash.Key(); t.has(key) {
		t.deleteSession(key)
	}
	return nil
}

func (t *memTx) deleteUserSessions(userID int64, exceptID string) []string {
	ids := []string{}
	for key := range t.s.sessions {
		if s := t.s.sessions[key]; s.UserID == userID && s.ID != exceptID {
			ids = append(ids, s.ID)
			t.deleteSession(key)
		}
	}
	slices.Sort(ids)
	return ids
}

func (t *memTx) DeleteUserSessions(_ context.Context, userID int64, exceptID string) ([]string, error) {
	return t.deleteUserSessions(userID, exceptID), nil
}

// --- Browsers ---

// browserHashFree reports whether hash is one no browser but self has.
func (t *memTx) browserHashFree(hash access.Hash, self string) error {
	if hash.IsZero() {
		return errNoHash
	}
	for id := range t.s.browsers {
		if id != self && t.s.browsers[id].TokenHash.Equal(hash) {
			return errHashTaken
		}
	}
	return nil
}

func (t *memTx) CreateBrowser(_ context.Context, b access.Browser) error {
	if b.ID == "" {
		return errNoBrowserID
	}
	if _, ok := t.s.browsers[b.ID]; ok {
		return errBrowserIDTaken
	}
	if err := t.browserHashFree(b.TokenHash, ""); err != nil {
		return err
	}
	t.s.browsers[b.ID] = b
	return nil
}

func (t *memTx) BrowserByHash(_ context.Context, tokenHash access.Hash) (access.Browser, bool, error) {
	for id := range t.s.browsers {
		if b := t.s.browsers[id]; !tokenHash.IsZero() && b.TokenHash.Equal(tokenHash) {
			return b, true, nil
		}
	}
	return access.Browser{}, false, nil
}

func (t *memTx) BrowserByID(_ context.Context, ref access.BrowserRef) (access.Browser, bool, error) {
	if !t.ownedBrowser(ref) {
		return access.Browser{}, false, nil
	}
	return t.s.browsers[ref.ID], true, nil
}

func (t *memTx) browsersWhere(match func(b *access.Browser) bool) []access.Browser {
	out := []access.Browser{}
	for _, id := range slices.Sorted(maps.Keys(t.s.browsers)) {
		if b := t.s.browsers[id]; match(&b) {
			out = append(out, b)
		}
	}
	return out
}

func (t *memTx) BrowsersByUserID(_ context.Context, userID int64) ([]access.Browser, error) {
	return t.browsersWhere(func(b *access.Browser) bool { return b.UserID == userID }), nil
}

func (t *memTx) ownedBrowser(ref access.BrowserRef) bool {
	b, ok := t.s.browsers[ref.ID]
	return ok && ref.UserID != 0 && b.UserID == ref.UserID
}

func (t *memTx) UpdateBrowser(_ context.Context, b access.Browser) error {
	if !t.ownedBrowser(access.BrowserRef{ID: b.ID, UserID: b.UserID}) {
		return account.ErrNotFound
	}
	if err := t.browserHashFree(b.TokenHash, b.ID); err != nil {
		return err
	}
	t.s.browsers[b.ID] = b
	return nil
}

func (t *memTx) DeleteBrowser(_ context.Context, ref access.BrowserRef) error {
	if !t.ownedBrowser(ref) {
		return account.ErrNotFound
	}
	delete(t.s.browsers, ref.ID)
	return nil
}

func (t *memTx) deleteUserBrowsers(userID int64) {
	maps.DeleteFunc(t.s.browsers, func(_ string, b access.Browser) bool { return b.UserID == userID })
}

func (t *memTx) EndedBrowsers(_ context.Context, now time.Time, limit int) ([]access.Browser, error) {
	if limit < 1 {
		return nil, errLimit
	}
	ended := t.browsersWhere(func(b *access.Browser) bool { return !b.Known(now) })
	return ended[:min(limit, len(ended))], nil
}

// --- Passkeys ---

func (t *memTx) CreatePasskey(_ context.Context, cred *access.PasskeyCredential) error {
	if len(cred.CredentialID) == 0 {
		return errNoCredentialID
	}
	if _, ok := t.s.credIDs[string(cred.CredentialID)]; ok {
		return account.ErrDuplicateCredential
	}
	id, err := nextID(&t.s.lastPasskey)
	if err != nil {
		return err
	}
	cp := cred.Clone()
	cp.ID = id
	t.s.passkeys[id] = *cp
	t.s.credIDs[string(cp.CredentialID)] = id
	cred.ID = id
	return nil
}

func (t *memTx) PasskeysByUserID(_ context.Context, userID int64) ([]access.PasskeyCredential, error) {
	out := []access.PasskeyCredential{}
	for _, id := range slices.Sorted(maps.Keys(t.s.passkeys)) {
		if p := t.s.passkeys[id]; p.UserID == userID {
			out = append(out, *p.Clone())
		}
	}
	return out, nil
}

func (t *memTx) AnyPasskey(_ context.Context, rpID string, mode account.SSOMode) (bool, error) {
	for _, p := range t.s.passkeys {
		u, ok := t.s.users[p.UserID]
		if ok && u.Enabled && p.RPID == rpID && (u.Owner || mode == account.SSOAlongside || mode == account.SSOForLinked && u.OIDC.IsZero()) {
			return true, nil
		}
	}
	return false, nil
}

func (t *memTx) UpdatePasskeyAfterLogin(_ context.Context, userID int64, credID []byte, upd access.PasskeyLoginUpdate) error {
	id, ok := t.s.credIDs[string(credID)]
	p := t.s.passkeys[id]
	if !ok || userID == 0 || p.UserID != userID {
		return account.ErrNotFound
	}
	p.LastUsedAt, p.SignCount, p.RawFlags, p.CloneWarning = upd.At, upd.SignCount, upd.RawFlags, upd.CloneWarning
	p.UserPresent, p.UserVerified, p.BackupEligible, p.BackupState = access.DecodePasskeyFlags(upd.RawFlags)
	t.s.passkeys[id] = p
	return nil
}

func (t *memTx) ownedPasskey(ref access.PasskeyRef) (access.PasskeyCredential, bool) {
	p, ok := t.s.passkeys[ref.ID]
	return p, ok && ref.UserID != 0 && p.UserID == ref.UserID
}

func (t *memTx) RenamePasskey(_ context.Context, ref access.PasskeyRef, name string) error {
	p, ok := t.ownedPasskey(ref)
	if !ok {
		return account.ErrNotFound
	}
	p.Name = name
	t.s.passkeys[p.ID] = p
	return nil
}

func (t *memTx) deletePasskey(id int64) {
	delete(t.s.credIDs, string(t.s.passkeys[id].CredentialID))
	delete(t.s.passkeys, id)
}

func (t *memTx) DeletePasskey(_ context.Context, ref access.PasskeyRef) error {
	p, ok := t.ownedPasskey(ref)
	if !ok {
		return account.ErrNotFound
	}
	t.deletePasskey(p.ID)
	return nil
}

func (t *memTx) deleteUserPasskeys(userID int64) []int64 {
	ids := []int64{}
	for _, id := range slices.Sorted(maps.Keys(t.s.passkeys)) {
		if t.s.passkeys[id].UserID == userID {
			ids = append(ids, id)
			t.deletePasskey(id)
		}
	}
	return ids
}

func (t *memTx) DeleteUserPasskeys(_ context.Context, userID int64) ([]int64, error) {
	return t.deleteUserPasskeys(userID), nil
}

// --- API keys ---

// keyHashesFree reports whether current and a non-zero previous are distinct
// and name no key but self in the one index of rule 23.
func (t *memTx) keyHashesFree(current, previous access.Hash, self int64) error {
	if current.IsZero() {
		return errNoHash
	}
	hashes := []access.Hash{current}
	if !previous.IsZero() {
		if previous.Equal(current) {
			return errHashTaken
		}
		hashes = append(hashes, previous)
	}
	for _, h := range hashes {
		if id, ok := t.s.keyHashes[h.Key()]; ok && id != self {
			return errHashTaken
		}
	}
	return nil
}

// putKey stores k and indexes its KeyHash and a non-zero PreviousHash.
func (t *memTx) putKey(k *access.Key) {
	t.s.keys[k.ID] = *k
	t.s.keyHashes[k.KeyHash.Key()] = k.ID
	if !k.PreviousHash.IsZero() {
		t.s.keyHashes[k.PreviousHash.Key()] = k.ID
	}
}

// unindexKey removes both of id's hashes from the index.
func (t *memTx) unindexKey(id int64) {
	k := t.s.keys[id]
	delete(t.s.keyHashes, k.KeyHash.Key())
	if !k.PreviousHash.IsZero() {
		delete(t.s.keyHashes, k.PreviousHash.Key())
	}
}

func (t *memTx) CreateAPIKey(_ context.Context, key *access.Key) error {
	if err := t.keyHashesFree(key.KeyHash, key.PreviousHash, 0); err != nil {
		return err
	}
	id, err := nextID(&t.s.lastKey)
	if err != nil {
		return err
	}
	cp := key.Clone()
	cp.ID = id
	cp.LineageIDs = append(cp.LineageIDs, id)
	t.putKey(cp)
	key.ID, key.LineageIDs = id, slices.Clone(cp.LineageIDs)
	return nil
}

func (t *memTx) APIKeyByHash(_ context.Context, hash access.Hash) (*access.Key, bool, error) {
	if hash.IsZero() {
		return nil, false, nil
	}
	id, ok := t.s.keyHashes[hash.Key()]
	if !ok {
		return nil, false, nil
	}
	return new(t.s.keys[id]).Clone(), true, nil
}

func (t *memTx) APIKeyByID(_ context.Context, id int64) (*access.Key, bool, error) {
	k, ok := t.s.keys[id]
	if !ok {
		return nil, false, nil
	}
	return k.Clone(), true, nil
}

func (t *memTx) listKeys(match func(access.Key) bool) []access.Key {
	out := []access.Key{}
	for _, id := range slices.Sorted(maps.Keys(t.s.keys)) {
		if k := t.s.keys[id]; match(k) {
			out = append(out, *k.Clone())
		}
	}
	return out
}

func (t *memTx) ListAPIKeysByUserID(_ context.Context, userID int64) ([]access.Key, error) {
	return t.listKeys(func(k access.Key) bool { return k.UserID == userID }), nil
}

func (t *memTx) ListAPIKeys(context.Context) ([]access.Key, error) {
	return t.listKeys(func(access.Key) bool { return true }), nil
}

func (t *memTx) deleteKey(id int64) {
	t.unindexKey(id)
	delete(t.s.keys, id)
}

func (t *memTx) ownedKey(ref access.KeyRef) (access.Key, bool) {
	k, ok := t.s.keys[ref.ID]
	return k, ok && ref.UserID != 0 && k.UserID == ref.UserID
}

func (t *memTx) DeleteAPIKey(_ context.Context, ref access.KeyRef) error {
	k, ok := t.ownedKey(ref)
	if !ok {
		return account.ErrNotFound
	}
	t.deleteKey(k.ID)
	return nil
}

func (t *memTx) deleteUserKeys(userID int64) []int64 {
	ids := []int64{}
	for _, id := range slices.Sorted(maps.Keys(t.s.keys)) {
		if t.s.keys[id].UserID == userID {
			ids = append(ids, id)
			t.deleteKey(id)
		}
	}
	return ids
}

func (t *memTx) DeleteUserAPIKeys(_ context.Context, userID int64) ([]int64, error) {
	return t.deleteUserKeys(userID), nil
}

func (t *memTx) TouchAPIKey(_ context.Context, keyID int64, hash access.Hash, at time.Time) error {
	if k, ok := t.s.keys[keyID]; ok && k.KeyHash.Equal(hash) && at.After(k.LastUsedAt) && !k.Off() {
		k.LastUsedAt = at
		t.s.keys[keyID] = k
	}
	return nil
}

func (t *memTx) UpdateAPIKeySecret(_ context.Context, ref access.KeyRef, sec access.KeySecret) error {
	k, ok := t.ownedKey(ref)
	if !ok {
		return account.ErrNotFound
	}
	if err := t.keyHashesFree(sec.KeyHash, sec.PreviousHash, k.ID); err != nil {
		return err
	}
	t.unindexKey(k.ID)
	k.KeyHash, k.KeyPrefix, k.KeySuffix = sec.KeyHash, sec.KeyPrefix, sec.KeySuffix
	k.PreviousHash, k.PreviousUntil, k.LastUsedAt = sec.PreviousHash, sec.PreviousUntil, time.Time{}
	t.putKey(&k)
	return nil
}

func (t *memTx) UpdateAPIKeyLabel(_ context.Context, ref access.KeyRef, label string) error {
	k, ok := t.ownedKey(ref)
	if !ok {
		return account.ErrNotFound
	}
	k.Label = label
	t.s.keys[k.ID] = k
	return nil
}

func (t *memTx) UpdateAPIKeyUse(_ context.Context, ref access.KeyRef, use access.KeyUse) error {
	k, ok := t.ownedKey(ref)
	if !ok {
		return account.ErrNotFound
	}
	k.Rights, k.Paused, k.PausedAbove = slices.Clone(use.Rights), use.Paused, use.PausedAbove
	t.s.keys[k.ID] = k
	return nil
}

// --- One-time tokens ---

func (t *memTx) CreateOneTimeToken(_ context.Context, tok access.OneTimeToken) error {
	switch {
	case tok.Hash.IsZero():
		return errNoHash
	case tok.ID == "":
		return errNoTokenID
	}
	key := tok.Hash.Key()
	if _, ok := t.s.tokens[key]; ok {
		return errHashTaken
	}
	if _, _, ok := t.tokenByID(tok.ID); ok {
		return errTokenIDTaken
	}
	t.s.tokens[key] = tok.Clone()
	return nil
}

func (t *memTx) tokenByID(id string) (access.HashKey, access.OneTimeToken, bool) {
	for key := range t.s.tokens {
		if tok := t.s.tokens[key]; tok.ID == id {
			return key, tok, true
		}
	}
	return access.HashKey{}, access.OneTimeToken{}, false
}

func (t *memTx) DeleteOneTimeToken(_ context.Context, id string, purpose access.TokenPurpose) (access.OneTimeToken, error) {
	key, tok, ok := t.tokenByID(id)
	if !ok || tok.Purpose != purpose {
		return access.OneTimeToken{}, account.ErrNotFound
	}
	delete(t.s.tokens, key)
	return tok, nil
}

func (t *memTx) OneTimeTokenByHash(_ context.Context, hash access.Hash) (access.OneTimeToken, bool, error) {
	tok, ok := t.s.tokens[hash.Key()]
	return tok.Clone(), ok, nil
}

func (t *memTx) ConsumeOneTimeToken(_ context.Context, hash access.Hash, now time.Time) (access.OneTimeToken, bool, error) {
	key := hash.Key()
	tok, ok := t.s.tokens[key]
	delete(t.s.tokens, key)
	if !ok || !tok.ExpiresAt.After(now) {
		return access.OneTimeToken{}, false, nil
	}
	return tok, true, nil
}

func (t *memTx) deleteTokens(match func(access.OneTimeToken) bool) int {
	n := 0
	for key := range t.s.tokens {
		if match(t.s.tokens[key]) {
			delete(t.s.tokens, key)
			n++
		}
	}
	return n
}

func (t *memTx) DeleteOneTimeTokens(_ context.Context, purpose access.TokenPurpose) (int, error) {
	return t.deleteTokens(func(tok access.OneTimeToken) bool { return tok.Purpose == purpose }), nil
}

func (t *memTx) LiveOneTimeTokens(_ context.Context, purposes []access.TokenPurpose, now time.Time) ([]access.OneTimeToken, error) {
	out := []access.OneTimeToken{}
	for key := range t.s.tokens {
		if tok := t.s.tokens[key]; slices.Contains(purposes, tok.Purpose) && tok.ExpiresAt.After(now) {
			out = append(out, tok.Clone())
		}
	}
	return out, nil
}

func (t *memTx) deleteIssuedBy(keyIDs []int64) int {
	return t.deleteTokens(func(tok access.OneTimeToken) bool {
		return tok.IssuedByKey != 0 && slices.Contains(keyIDs, tok.IssuedByKey)
	})
}

func (t *memTx) DeleteOneTimeTokensIssuedBy(_ context.Context, keyIDs []int64) (int, error) {
	return t.deleteIssuedBy(keyIDs), nil
}

// --- Second factors, temporary passwords and the SSO mode ---

func (t *memTx) TOTPByUserID(_ context.Context, userID int64) (access.TOTP, bool, error) {
	rec, ok := t.s.totp[userID]
	return rec, ok, nil
}

func (t *memTx) SetTOTP(_ context.Context, rec access.TOTP) error {
	t.s.totp[rec.UserID] = rec
	return nil
}

func (t *memTx) DeleteTOTP(_ context.Context, userID int64) error {
	delete(t.s.totp, userID)
	return nil
}

func (t *memTx) ListTOTP(_ context.Context, afterUserID int64, limit int) ([]access.TOTP, error) {
	if limit < 1 {
		return nil, errLimit
	}
	out := []access.TOTP{}
	for _, id := range slices.Sorted(maps.Keys(t.s.totp)) {
		if id > afterUserID && len(out) < limit {
			out = append(out, t.s.totp[id])
		}
	}
	return out, nil
}

func (t *memTx) RecoveryCodeByUserID(_ context.Context, userID int64) (access.RecoveryCode, bool, error) {
	rec, ok := t.s.recovery[userID]
	return rec, ok, nil
}

func (t *memTx) SetRecoveryCode(_ context.Context, rec access.RecoveryCode) error {
	t.s.recovery[rec.UserID] = rec
	return nil
}

func (t *memTx) DeleteRecoveryCode(_ context.Context, userID int64) error {
	delete(t.s.recovery, userID)
	return nil
}

func (t *memTx) TemporaryPasswordByUserID(_ context.Context, userID int64) (access.TemporaryPassword, bool, error) {
	rec, ok := t.s.temporary[userID]
	return rec, ok, nil
}

func (t *memTx) SetTemporaryPassword(_ context.Context, rec access.TemporaryPassword) error {
	t.s.temporary[rec.UserID] = rec
	return nil
}

func (t *memTx) DeleteTemporaryPassword(_ context.Context, userID int64) error {
	delete(t.s.temporary, userID)
	return nil
}

func (t *memTx) ProviderCheckByUserID(_ context.Context, userID int64) (account.ProviderCheck, bool, error) {
	rec, ok := t.s.checks[userID]
	return rec, ok, nil
}

func (t *memTx) SetProviderCheck(_ context.Context, rec account.ProviderCheck) error {
	t.s.checks[rec.UserID] = rec
	return nil
}

func (t *memTx) SilentProviderChecks(_ context.Context, asked, silent time.Time) (people int, since time.Time, err error) {
	for _, rec := range t.s.checks {
		last := rec.GoodAt
		if rec.SilentSince.After(last) {
			last = rec.SilentSince
		}
		if !rec.AskedAt.After(asked) || last.After(silent) {
			continue
		}
		people++
		if since.IsZero() || last.Before(since) {
			since = last
		}
	}
	return people, since, nil
}

func (t *memTx) DeleteProviderCheck(_ context.Context, userID int64) error {
	delete(t.s.checks, userID)
	return nil
}

func (t *memTx) SSOMode(context.Context) (account.SSOMode, bool, error) {
	return t.s.ssoMode, t.s.ssoSet, nil
}

func (t *memTx) SetSSOMode(_ context.Context, mode account.SSOMode) error {
	t.s.ssoMode, t.s.ssoSet = mode, true
	return nil
}

func (t *memTx) SessionPolicy(context.Context) (account.SessionPolicy, bool, error) {
	return t.s.policy, t.s.policySet, nil
}

func (t *memTx) SetSessionPolicy(_ context.Context, p account.SessionPolicy) error {
	t.s.policy, t.s.policySet = p, true
	return nil
}

func (t *memTx) FactorOff(context.Context) (account.FactorOff, error) { return t.s.factorOff, nil }

func (t *memTx) SetFactorOff(_ context.Context, f account.FactorOff) error {
	t.s.factorOff = f
	return nil
}

// --- Failure records ---

func (t *memTx) AuthFailure(_ context.Context, ref account.FailureRef) (account.FailureCount, bool, error) {
	f, ok := t.s.failures[ref]
	return f, ok, nil
}

func (t *memTx) PutAuthFailure(_ context.Context, f account.FailureCount) error {
	t.s.failures[f.FailureRef] = f
	return nil
}

func (t *memTx) UnreportedFailures(context.Context) ([]account.FailureCount, error) {
	out := []account.FailureCount{}
	for _, f := range t.s.failures {
		if f.Unreported {
			out = append(out, f)
		}
	}
	return out, nil
}

func (t *memTx) DeleteAuthFailure(_ context.Context, ref account.FailureRef) error {
	delete(t.s.failures, ref)
	return nil
}

func (t *memTx) DeleteAuthFailures(_ context.Context, name string, methods []access.Method) error {
	for _, m := range methods {
		delete(t.s.failures, account.FailureRef{Name: name, Method: m})
	}
	return nil
}

func (t *memTx) prune(keep []string) int64 {
	var n int64
	for ref := range t.s.failures {
		if !slices.Contains(keep, ref.Name) {
			delete(t.s.failures, ref)
			n++
		}
	}
	return n
}

func (t *memTx) PruneAuthFailures(_ context.Context, keep []string) (int64, error) {
	return t.prune(keep), nil
}

// --- Security log ---

// cloneEntry returns a deep copy of e.
func cloneEntry(e *account.LogEntry) account.LogEntry {
	cp := *e
	cp.Event.SessionIDs = slices.Clone(e.Event.SessionIDs)
	cp.Event.Added, cp.Event.Removed = slices.Clone(e.Event.Added), slices.Clone(e.Event.Removed)
	return cp
}

func (t *memTx) AppendLog(_ context.Context, e *account.LogEntry) error {
	if !slices.Contains(account.LogClasses(), e.Class) {
		return errLogClass
	}
	if t.s.lastLog >= maxID {
		return errIDsExhausted
	}
	t.s.lastLog++
	cp := cloneEntry(e)
	cp.Event.Seq = t.s.lastLog
	l := t.s.log[e.Class]
	l.entries = append(l.entries, cp)
	t.s.log[e.Class] = l
	e.Event.Seq = cp.Event.Seq
	return nil
}

func (t *memTx) ListLog(_ context.Context, r account.LogRange) ([]account.LogEntry, error) {
	if r.Limit < 1 {
		return nil, errLogLimit
	}
	out := []account.LogEntry{}
	for _, class := range account.LogClasses() {
		for i := range t.s.log[class].entries {
			e := &t.s.log[class].entries[i]
			if seq := e.Event.Seq; seq > r.AfterSeq && (r.BeforeSeq == 0 || seq < r.BeforeSeq) && (r.UserID == 0 || e.Event.UserID == r.UserID) {
				out = append(out, cloneEntry(e))
			}
		}
	}
	slices.SortFunc(out, func(a, b account.LogEntry) int {
		if r.Descending {
			a, b = b, a
		}
		return cmp.Compare(a.Event.Seq, b.Event.Seq)
	})
	return out[:min(r.Limit, len(out))], nil
}

// pruneLog applies p to the copy and returns how many entries it removed.
func (t *memTx) pruneLog(p account.LogPrune) (int, error) {
	switch {
	case p.Limit < 1:
		return 0, errLogLimit
	case p.Keep < 0, (p.Keep > 0) == !p.Before.IsZero():
		return 0, errLogCriterion
	}
	l, ok := t.s.log[p.Class]
	if !ok {
		return 0, nil
	}
	var n int
	if p.Keep > 0 {
		n = min(p.Limit, max(len(l.entries)-p.Keep, 0))
		l.entries = l.entries[n:]
		l.evicted += uint64(n)
	} else {
		l.entries = slices.DeleteFunc(l.entries, func(e account.LogEntry) bool {
			if n < p.Limit && e.At.Before(p.Before) {
				n++
				return true
			}
			return false
		})
	}
	t.s.log[p.Class] = l
	return n, nil
}

func (t *memTx) PruneLog(_ context.Context, p account.LogPrune) (int, error) {
	return t.pruneLog(p)
}

func (t *memTx) LogStats(context.Context) ([]account.LogClassStats, error) {
	out := []account.LogClassStats{}
	for _, class := range account.LogClasses() {
		if l, ok := t.s.log[class]; ok {
			out = append(out, account.LogClassStats{Class: class, Count: len(l.entries), Evicted: l.evicted})
		}
	}
	return out, nil
}

func (t *memTx) LogHead(context.Context) (account.LogHead, error) {
	return account.LogHead{Epoch: t.s.epoch, History: t.s.history, Seq: t.s.lastLog}, nil
}

// --- Sweeper ---

// cleanup deletes up to limit sessions ValidateSession refuses, in session ID
// order, and returns their refs.
func (t *memTx) cleanup(now time.Time, timeouts access.SessionTimeouts, limit int) []access.SessionRef {
	var expired []access.SessionRef
	for key := range t.s.sessions {
		if s := t.s.sessions[key]; access.ValidateSession(&s, timeouts, now) != nil {
			expired = append(expired, access.SessionRef{ID: s.ID, UserID: s.UserID})
		}
	}
	slices.SortFunc(expired, func(a, b access.SessionRef) int { return cmp.Compare(a.ID, b.ID) })
	expired = expired[:min(limit, len(expired))]
	for _, ref := range expired {
		t.deleteSession(t.s.sessionIDs[ref.ID])
	}
	return expired
}

// CleanupExpiredSessions deletes at most limit of the sessions
// [access.ValidateSession] refuses, in one snapshot swap, and returns their
// refs. It refuses a limit below 1 and a non-positive timeout.
func (m *MemStore) CleanupExpiredSessions(_ context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	switch {
	case limit < 1:
		return nil, errLimit
	case timeouts.Idle <= 0 || timeouts.TrustedIdle <= 0:
		return nil, errTimeouts
	}
	var refs []access.SessionRef
	err := m.write(func(tx *memTx) (bool, error) {
		refs = tx.cleanup(now, timeouts, limit)
		return len(refs) > 0, nil
	})
	return refs, err
}

// CleanupExpiredOneTimeTokens deletes every token whose ExpiresAt is not
// after now.
func (m *MemStore) CleanupExpiredOneTimeTokens(_ context.Context, now time.Time) (int64, error) {
	var n int
	err := m.write(func(tx *memTx) (bool, error) {
		n = tx.deleteTokens(func(tok access.OneTimeToken) bool { return !tok.ExpiresAt.After(now) })
		return n > 0, nil
	})
	return int64(n), err
}

// clearRetired zeroes the previous secret of up to limit keys, in key ID
// order, whose previous secret no longer verifies at now, and returns how
// many it cleared.
func (t *memTx) clearRetired(now time.Time, limit int) int {
	n := 0
	for _, id := range slices.Sorted(maps.Keys(t.s.keys)) {
		if n == limit {
			break
		}
		k := t.s.keys[id]
		if k.PreviousHash.IsZero() || (now.Before(k.PreviousUntil) && k.LastUsedAt.IsZero()) {
			continue
		}
		t.unindexKey(id)
		k.PreviousHash, k.PreviousUntil = access.Hash{}, time.Time{}
		t.putKey(&k)
		n++
	}
	return n
}

// ClearRetiredAPIKeySecrets clears at most limit retired previous secrets in
// one snapshot swap. It refuses a limit below 1.
func (m *MemStore) ClearRetiredAPIKeySecrets(_ context.Context, now time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, errLimit
	}
	var n int
	err := m.write(func(tx *memTx) (bool, error) {
		n = tx.clearRetired(now, limit)
		return n > 0, nil
	})
	return n, err
}
