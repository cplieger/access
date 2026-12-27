// Package memstore is the account.Store behind fixturestore. Its state and
// transaction are exported for accesstest's red checks, which break them to
// prove the store contract catches each break.
package memstore

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// maxID is the largest ID a JSON number keeps exactly (rule 17).
const maxID = 1<<53 - 1

var (
	// ErrHashTaken refuses a session or token whose hash is stored.
	ErrHashTaken        = errors.New("fixturestore: hash already stored")
	errSessionIDTaken   = errors.New("fixturestore: session ID already stored")
	errHandleTaken      = errors.New("fixturestore: WebAuthn handle already stored")
	errNoHash           = errors.New("fixturestore: record has no hash")
	errNoSessionID      = errors.New("fixturestore: session has no ID")
	errNoCredentialID   = errors.New("fixturestore: passkey has no credential ID")
	errRotationIdentity = errors.New("fixturestore: rotation changes the session's ID or user")
	errIDsExhausted     = errors.New("fixturestore: IDs exhausted")
	// ErrLimit refuses a sweep limit below 1.
	ErrLimit = errors.New("fixturestore: limit below 1")
	// ErrTimeouts refuses a cleanup with a non-positive timeout.
	ErrTimeouts     = errors.New("fixturestore: cleanup timeouts not positive")
	errLogClass     = errors.New("fixturestore: log entry of no LogClasses class")
	errLogLimit     = errors.New("fixturestore: log limit below 1")
	errLogCriterion = errors.New("fixturestore: log prune needs exactly one of a positive Keep and a non-zero Before")
)

// Store is an in-memory [account.Store]. Every read returns a deep copy
// and every write stores one. Writers serialise on a mutex and publish a
// copied state through an atomic pointer, so a read takes no lock and never
// waits on a write. Construct it with [New].
type Store struct {
	// Medium, when set, persists each write's new state under the writer
	// mutex before it is published; its error fails the write, which then
	// publishes the state only when the medium holds it. Set it before the
	// store's first use.
	Medium Medium
	Snap   atomic.Pointer[State]
	Mu     sync.Mutex
}

// Medium persists a Store's writes. written reports that the medium holds
// s, an error or not, so memory never disagrees with it.
type Medium interface {
	Persist(s *State) (written bool, err error)
}

var _ account.Store = (*Store)(nil)

// New returns an empty Store.
func New() *Store {
	m := &Store{}
	m.Snap.Store(empty())
	return m
}

func empty() *State {
	return &State{
		Users:      map[int64]access.User{},
		Usernames:  map[string]int64{},
		OIDC:       map[access.OIDCIdentity]int64{},
		Handles:    map[string]int64{},
		Sessions:   map[access.HashKey]access.Session{},
		SessionIDs: map[string]access.HashKey{},
		Passkeys:   map[int64]access.PasskeyCredential{},
		CredIDs:    map[string]int64{},
		Keys:       map[int64]access.Key{},
		KeyHashes:  map[access.HashKey]int64{},
		Tokens:     map[access.HashKey]access.OneTimeToken{},
		TOTP:       map[int64]access.TOTP{},
		Recovery:   map[int64]access.RecoveryCode{},
		Temporary:  map[int64]access.TemporaryPassword{},
		Failures:   map[account.FailureRef]account.FailureCount{},
		Log:        map[account.LogClass]ClassLog{},
	}
}

// State is one published snapshot. A record stored in it is never changed
// in place: a write replaces the whole value in a cloned map, so a reader
// of an older snapshot never sees a write.
type State struct {
	Users        map[int64]access.User
	Usernames    map[string]int64
	OIDC         map[access.OIDCIdentity]int64
	Handles      map[string]int64 // string(WebAuthnHandle)
	Sessions     map[access.HashKey]access.Session
	SessionIDs   map[string]access.HashKey
	Passkeys     map[int64]access.PasskeyCredential
	CredIDs      map[string]int64 // string(CredentialID)
	Keys         map[int64]access.Key
	KeyHashes    map[access.HashKey]int64
	Tokens       map[access.HashKey]access.OneTimeToken
	TOTP         map[int64]access.TOTP // by UserID, as are recovery and temporary
	Recovery     map[int64]access.RecoveryCode
	Temporary    map[int64]access.TemporaryPassword
	Failures     map[account.FailureRef]account.FailureCount
	Log          map[account.LogClass]ClassLog
	Attributions []access.KeyAttribution // ascending ID
	Policy       account.SessionPolicy
	SSOMode      account.SSOMode
	SSOSet       bool
	PolicySet    bool
	// The high-water marks of rules 17 and 22: a delete or a prune never
	// lowers them, and a rolled-back Update discards its copy, so no ID or
	// Seq is ever handed out twice.
	LastUser, LastPasskey, LastKey, LastAttribution int64
	LastLog                                         uint64
}

// ClassLog is one class's entries in ascending Seq and its Keep evictions.
type ClassLog struct {
	Entries []account.LogEntry
	Evicted uint64
}

// Clone returns a copy of s whose maps and slices a write may change
// without touching s.
func (s *State) Clone() *State {
	c := *s
	c.Users = maps.Clone(s.Users)
	c.Usernames = maps.Clone(s.Usernames)
	c.OIDC = maps.Clone(s.OIDC)
	c.Handles = maps.Clone(s.Handles)
	c.Sessions = maps.Clone(s.Sessions)
	c.SessionIDs = maps.Clone(s.SessionIDs)
	c.Passkeys = maps.Clone(s.Passkeys)
	c.CredIDs = maps.Clone(s.CredIDs)
	c.Keys = maps.Clone(s.Keys)
	c.KeyHashes = maps.Clone(s.KeyHashes)
	c.Tokens = maps.Clone(s.Tokens)
	c.TOTP = maps.Clone(s.TOTP)
	c.Recovery = maps.Clone(s.Recovery)
	c.Temporary = maps.Clone(s.Temporary)
	c.Failures = maps.Clone(s.Failures)
	c.Attributions = slices.Clone(s.Attributions)
	c.Log = make(map[account.LogClass]ClassLog, len(s.Log))
	for class, l := range s.Log {
		c.Log[class] = ClassLog{Entries: slices.Clone(l.Entries), Evicted: l.Evicted}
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

// View is a read on the published snapshot.
func (m *Store) View() *Tx { return &Tx{S: m.Snap.Load()} }

// Write runs fn on a private copy of the snapshot under the writer mutex and
// publishes the copy when fn changed it without error. A panic in fn
// publishes nothing and propagates.
func (m *Store) Write(fn func(tx *Tx) (changed bool, err error)) error {
	m.Mu.Lock()
	defer m.Mu.Unlock()
	tx := &Tx{S: m.Snap.Load().Clone()}
	changed, err := fn(tx)
	if err != nil || !changed {
		return err
	}
	if m.Medium != nil {
		written, err := m.Medium.Persist(tx.S)
		if written {
			m.Snap.Store(tx.S)
		}
		return err
	}
	m.Snap.Store(tx.S)
	return nil
}

// Update runs fn on a private copy of the store and publishes it when fn
// returns nil; an error or a panic publishes nothing.
func (m *Store) Update(_ context.Context, fn func(tx account.Tx) error) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, fn(tx) })
}

// Tx implements [account.Tx] over one state: the published snapshot for
// a read, a private copy for a write.
type Tx struct{ S *State }

var _ account.Tx = (*Tx)(nil)

// --- Users ---

// claims reports the first uniqueness rule u breaks against every other user.
func (t *Tx) claims(u *access.User) error {
	if id, ok := t.S.Usernames[u.Username]; ok && id != u.ID {
		return account.ErrUsernameTaken
	}
	if !u.OIDC.IsZero() {
		if id, ok := t.S.OIDC[u.OIDC]; ok && id != u.ID {
			return account.ErrOIDCIdentityTaken
		}
	}
	if len(u.WebAuthnHandle) > 0 {
		if id, ok := t.S.Handles[string(u.WebAuthnHandle)]; ok && id != u.ID {
			return errHandleTaken
		}
	}
	return nil
}

func (t *Tx) unindexUser(id int64) {
	old, ok := t.S.Users[id]
	if !ok {
		return
	}
	delete(t.S.Usernames, old.Username)
	if !old.OIDC.IsZero() {
		delete(t.S.OIDC, old.OIDC)
	}
	if len(old.WebAuthnHandle) > 0 {
		delete(t.S.Handles, string(old.WebAuthnHandle))
	}
	delete(t.S.Users, id)
}

func (t *Tx) putUser(u *access.User) {
	t.unindexUser(u.ID)
	t.S.Users[u.ID] = *u.Clone()
	t.S.Usernames[u.Username] = u.ID
	if !u.OIDC.IsZero() {
		t.S.OIDC[u.OIDC] = u.ID
	}
	if len(u.WebAuthnHandle) > 0 {
		t.S.Handles[string(u.WebAuthnHandle)] = u.ID
	}
}

// CreateUser implements [account.Tx].
func (t *Tx) CreateUser(_ context.Context, user *access.User) error {
	cp := user.Clone()
	cp.ID = 0
	if err := t.claims(cp); err != nil {
		return err
	}
	id, err := nextID(&t.S.LastUser)
	if err != nil {
		return err
	}
	cp.ID = id
	t.putUser(cp)
	user.ID = id
	return nil
}

// CreateInitialUser implements [account.Tx].
func (t *Tx) CreateInitialUser(ctx context.Context, user *access.User) error {
	if len(t.S.Users) > 0 {
		return account.ErrSetupComplete
	}
	return t.CreateUser(ctx, user)
}

func (t *Tx) userBy(id int64, ok bool) (*access.User, bool, error) {
	if !ok {
		return nil, false, nil
	}
	u, ok := t.S.Users[id]
	if !ok {
		return nil, false, nil
	}
	return u.Clone(), true, nil
}

// UserByID implements [account.Tx].
func (t *Tx) UserByID(_ context.Context, id int64) (*access.User, bool, error) {
	return t.userBy(id, true)
}

// UserByUsername implements [account.Tx].
func (t *Tx) UserByUsername(_ context.Context, canonical string) (*access.User, bool, error) {
	id, ok := t.S.Usernames[canonical]
	return t.userBy(id, ok)
}

// UserByOIDC implements [account.Tx].
func (t *Tx) UserByOIDC(_ context.Context, ident access.OIDCIdentity) (*access.User, bool, error) {
	id, ok := t.S.OIDC[ident]
	return t.userBy(id, ok && !ident.IsZero())
}

// UserByWebAuthnHandle implements [account.Tx].
func (t *Tx) UserByWebAuthnHandle(_ context.Context, handle []byte) (*access.User, bool, error) {
	id, ok := t.S.Handles[string(handle)]
	return t.userBy(id, ok && len(handle) > 0)
}

// ListUsers implements [account.Tx].
func (t *Tx) ListUsers(context.Context) ([]access.User, error) {
	out := make([]access.User, 0, len(t.S.Users))
	for _, id := range slices.Sorted(maps.Keys(t.S.Users)) {
		out = append(out, *new(t.S.Users[id]).Clone())
	}
	return out, nil
}

// UpdateUser implements [account.Tx].
func (t *Tx) UpdateUser(_ context.Context, user *access.User) error {
	if _, ok := t.S.Users[user.ID]; !ok {
		return account.ErrNotFound
	}
	if err := t.claims(user); err != nil {
		return err
	}
	t.putUser(user)
	return nil
}

// DeleteUser implements [account.Tx].
func (t *Tx) DeleteUser(_ context.Context, id int64) error {
	if _, ok := t.S.Users[id]; !ok {
		return account.ErrNotFound
	}
	t.unindexUser(id)
	t.deleteUserSessions(id, "")
	t.deleteUserPasskeys(id)
	t.deleteUserKeys(id)
	t.S.Attributions = slices.DeleteFunc(t.S.Attributions, func(a access.KeyAttribution) bool { return a.UserID == id })
	delete(t.S.TOTP, id)
	delete(t.S.Recovery, id)
	delete(t.S.Temporary, id)
	return nil
}

// UserCount implements [account.Tx].
func (t *Tx) UserCount(context.Context) (int, error) { return len(t.S.Users), nil }

// UsersWaiting implements [account.Tx].
func (t *Tx) UsersWaiting(_ context.Context, limit int) ([]access.User, error) {
	if limit < 1 {
		return nil, ErrLimit
	}
	var ids []int64
	for id := range t.S.Users {
		if t.S.Users[id].WaitingApproval {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b int64) int {
		return cmp.Or(t.S.Users[a].CreatedAt.Compare(t.S.Users[b].CreatedAt), cmp.Compare(a, b))
	})
	out := make([]access.User, 0, min(limit, len(ids)))
	for _, id := range ids[:min(limit, len(ids))] {
		out = append(out, *new(t.S.Users[id]).Clone())
	}
	return out, nil
}

// --- Sessions ---

// CreateSession implements [account.Tx].
func (t *Tx) CreateSession(_ context.Context, sess *access.Session) error {
	switch {
	case sess.TokenHash.IsZero():
		return errNoHash
	case sess.ID == "":
		return errNoSessionID
	}
	key := sess.TokenHash.Key()
	if _, ok := t.S.Sessions[key]; ok {
		return ErrHashTaken
	}
	if _, ok := t.S.SessionIDs[sess.ID]; ok {
		return errSessionIDTaken
	}
	t.S.Sessions[key] = *sess
	t.S.SessionIDs[sess.ID] = key
	return nil
}

// SessionByHash implements [account.Tx].
func (t *Tx) SessionByHash(_ context.Context, tokenHash access.Hash) (*access.Session, bool, error) {
	s, ok := t.S.Sessions[tokenHash.Key()]
	if !ok {
		return nil, false, nil
	}
	return &s, true, nil
}

// SessionsByUserID implements [account.Tx].
func (t *Tx) SessionsByUserID(_ context.Context, userID int64) ([]access.Session, error) {
	out := []access.Session{}
	for key := range t.S.Sessions {
		if s := t.S.Sessions[key]; s.UserID == userID {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b access.Session) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

// activity applies rule 21 and reports whether it wrote.
func (t *Tx) activity(tokenHash access.Hash, act access.SessionActivity) bool {
	key := tokenHash.Key()
	s, ok := t.S.Sessions[key]
	if !ok || !act.At.After(s.LastActivity) {
		return false
	}
	s.LastActivity, s.LastIP = act.At, act.IP
	t.S.Sessions[key] = s
	return true
}

// UpdateSessionActivity implements [account.Tx].
func (t *Tx) UpdateSessionActivity(_ context.Context, tokenHash access.Hash, act access.SessionActivity) error {
	t.activity(tokenHash, act)
	return nil
}

// owned returns the hash key of ref's session when ref names a session of
// ref.UserID.
func (t *Tx) owned(ref access.SessionRef) (access.HashKey, bool) {
	key, ok := t.S.SessionIDs[ref.ID]
	if !ok || ref.UserID == 0 || t.S.Sessions[key].UserID != ref.UserID {
		return access.HashKey{}, false
	}
	return key, true
}

// RotateSession implements [account.Tx].
func (t *Tx) RotateSession(_ context.Context, rot account.Rotation) error { //nolint:gocritic // hugeParam: account.SessionStore's signature
	key, ok := t.owned(access.SessionRef{ID: rot.ID, UserID: rot.UserID})
	if !ok {
		return account.ErrNotFound
	}
	cur := t.S.Sessions[key]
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
	if _, taken := t.S.Sessions[nextKey]; taken && nextKey != key {
		return ErrHashTaken
	}
	if cur.LastActivity.After(next.LastActivity) {
		next.LastActivity, next.LastIP = cur.LastActivity, cur.LastIP
	}
	delete(t.S.Sessions, key)
	t.S.Sessions[nextKey] = next
	t.S.SessionIDs[next.ID] = nextKey
	return nil
}

// UpdateSessionLabel implements [account.Tx].
func (t *Tx) UpdateSessionLabel(_ context.Context, ref access.SessionRef, label string) error {
	key, ok := t.owned(ref)
	if !ok {
		return account.ErrNotFound
	}
	s := t.S.Sessions[key]
	s.Label = label
	t.S.Sessions[key] = s
	return nil
}

func (t *Tx) has(key access.HashKey) bool {
	_, ok := t.S.Sessions[key]
	return ok
}

// DeleteSessionKey removes the session stored under key and its ID index.
func (t *Tx) DeleteSessionKey(key access.HashKey) {
	delete(t.S.SessionIDs, t.S.Sessions[key].ID)
	delete(t.S.Sessions, key)
}

// DeleteSession implements [account.Tx].
func (t *Tx) DeleteSession(_ context.Context, ref access.SessionRef) error {
	key, ok := t.owned(ref)
	if !ok {
		return account.ErrNotFound
	}
	t.DeleteSessionKey(key)
	return nil
}

// DeleteSessionByHash implements [account.Tx].
func (t *Tx) DeleteSessionByHash(_ context.Context, tokenHash access.Hash) error {
	if key := tokenHash.Key(); t.has(key) {
		t.DeleteSessionKey(key)
	}
	return nil
}

func (t *Tx) deleteUserSessions(userID int64, exceptID string) []string {
	ids := []string{}
	for key := range t.S.Sessions {
		if s := t.S.Sessions[key]; s.UserID == userID && s.ID != exceptID {
			ids = append(ids, s.ID)
			t.DeleteSessionKey(key)
		}
	}
	slices.Sort(ids)
	return ids
}

// DeleteUserSessions implements [account.Tx].
func (t *Tx) DeleteUserSessions(_ context.Context, userID int64, exceptID string) ([]string, error) {
	return t.deleteUserSessions(userID, exceptID), nil
}

// --- Passkeys ---

// CreatePasskey implements [account.Tx].
func (t *Tx) CreatePasskey(_ context.Context, cred *access.PasskeyCredential) error {
	if len(cred.CredentialID) == 0 {
		return errNoCredentialID
	}
	if _, ok := t.S.CredIDs[string(cred.CredentialID)]; ok {
		return account.ErrDuplicateCredential
	}
	id, err := nextID(&t.S.LastPasskey)
	if err != nil {
		return err
	}
	cp := cred.Clone()
	cp.ID = id
	t.S.Passkeys[id] = *cp
	t.S.CredIDs[string(cp.CredentialID)] = id
	cred.ID = id
	return nil
}

// PasskeysByUserID implements [account.Tx].
func (t *Tx) PasskeysByUserID(_ context.Context, userID int64) ([]access.PasskeyCredential, error) {
	out := []access.PasskeyCredential{}
	for _, id := range slices.Sorted(maps.Keys(t.S.Passkeys)) {
		if p := t.S.Passkeys[id]; p.UserID == userID {
			out = append(out, *p.Clone())
		}
	}
	return out, nil
}

// UpdatePasskeyAfterLogin implements [account.Tx].
func (t *Tx) UpdatePasskeyAfterLogin(_ context.Context, userID int64, credID []byte, upd access.PasskeyLoginUpdate) error {
	id, ok := t.S.CredIDs[string(credID)]
	p := t.S.Passkeys[id]
	if !ok || userID == 0 || p.UserID != userID {
		return account.ErrNotFound
	}
	p.LastUsedAt, p.SignCount, p.RawFlags, p.CloneWarning = upd.At, upd.SignCount, upd.RawFlags, upd.CloneWarning
	p.UserPresent, p.UserVerified, p.BackupEligible, p.BackupState = access.DecodePasskeyFlags(upd.RawFlags)
	t.S.Passkeys[id] = p
	return nil
}

func (t *Tx) ownedPasskey(ref access.PasskeyRef) (access.PasskeyCredential, bool) {
	p, ok := t.S.Passkeys[ref.ID]
	return p, ok && ref.UserID != 0 && p.UserID == ref.UserID
}

// RenamePasskey implements [account.Tx].
func (t *Tx) RenamePasskey(_ context.Context, ref access.PasskeyRef, name string) error {
	p, ok := t.ownedPasskey(ref)
	if !ok {
		return account.ErrNotFound
	}
	p.Name = name
	t.S.Passkeys[p.ID] = p
	return nil
}

func (t *Tx) deletePasskey(id int64) {
	delete(t.S.CredIDs, string(t.S.Passkeys[id].CredentialID))
	delete(t.S.Passkeys, id)
}

// DeletePasskey implements [account.Tx].
func (t *Tx) DeletePasskey(_ context.Context, ref access.PasskeyRef) error {
	p, ok := t.ownedPasskey(ref)
	if !ok {
		return account.ErrNotFound
	}
	t.deletePasskey(p.ID)
	return nil
}

func (t *Tx) deleteUserPasskeys(userID int64) []int64 {
	ids := []int64{}
	for _, id := range slices.Sorted(maps.Keys(t.S.Passkeys)) {
		if t.S.Passkeys[id].UserID == userID {
			ids = append(ids, id)
			t.deletePasskey(id)
		}
	}
	return ids
}

// DeleteUserPasskeys implements [account.Tx].
func (t *Tx) DeleteUserPasskeys(_ context.Context, userID int64) ([]int64, error) {
	return t.deleteUserPasskeys(userID), nil
}

// --- API keys ---

// keyHashesFree reports whether current and a non-zero previous are distinct
// and name no key but self in the one index of rule 23.
func (t *Tx) keyHashesFree(current, previous access.Hash, self int64) error {
	if current.IsZero() {
		return errNoHash
	}
	hashes := []access.Hash{current}
	if !previous.IsZero() {
		if previous.Equal(current) {
			return ErrHashTaken
		}
		hashes = append(hashes, previous)
	}
	for _, h := range hashes {
		if id, ok := t.S.KeyHashes[h.Key()]; ok && id != self {
			return ErrHashTaken
		}
	}
	return nil
}

// PutKey stores k and indexes its KeyHash and a non-zero PreviousHash.
func (t *Tx) PutKey(k *access.Key) {
	t.S.Keys[k.ID] = *k
	t.S.KeyHashes[k.KeyHash.Key()] = k.ID
	if !k.PreviousHash.IsZero() {
		t.S.KeyHashes[k.PreviousHash.Key()] = k.ID
	}
}

// UnindexKey removes both of id's hashes from the index.
func (t *Tx) UnindexKey(id int64) {
	k := t.S.Keys[id]
	delete(t.S.KeyHashes, k.KeyHash.Key())
	if !k.PreviousHash.IsZero() {
		delete(t.S.KeyHashes, k.PreviousHash.Key())
	}
}

// CreateAPIKey implements [account.Tx].
func (t *Tx) CreateAPIKey(_ context.Context, key *access.Key) error {
	if err := t.keyHashesFree(key.KeyHash, key.PreviousHash, 0); err != nil {
		return err
	}
	id, err := nextID(&t.S.LastKey)
	if err != nil {
		return err
	}
	cp := key.Clone()
	cp.ID = id
	cp.LineageIDs = append(cp.LineageIDs, id)
	t.PutKey(cp)
	key.ID, key.LineageIDs = id, slices.Clone(cp.LineageIDs)
	return nil
}

// APIKeyByHash implements [account.Tx].
func (t *Tx) APIKeyByHash(_ context.Context, hash access.Hash) (*access.Key, bool, error) {
	if hash.IsZero() {
		return nil, false, nil
	}
	id, ok := t.S.KeyHashes[hash.Key()]
	if !ok {
		return nil, false, nil
	}
	return new(t.S.Keys[id]).Clone(), true, nil
}

func (t *Tx) listKeys(match func(access.Key) bool) []access.Key {
	out := []access.Key{}
	for _, id := range slices.Sorted(maps.Keys(t.S.Keys)) {
		if k := t.S.Keys[id]; match(k) {
			out = append(out, *k.Clone())
		}
	}
	return out
}

// ListAPIKeysByUserID implements [account.Tx].
func (t *Tx) ListAPIKeysByUserID(_ context.Context, userID int64) ([]access.Key, error) {
	return t.listKeys(func(k access.Key) bool { return k.UserID == userID }), nil
}

// ListAPIKeys implements [account.Tx].
func (t *Tx) ListAPIKeys(context.Context) ([]access.Key, error) {
	return t.listKeys(func(access.Key) bool { return true }), nil
}

func (t *Tx) deleteKey(id int64) {
	t.UnindexKey(id)
	delete(t.S.Keys, id)
}

func (t *Tx) ownedKey(ref access.KeyRef) (access.Key, bool) {
	k, ok := t.S.Keys[ref.ID]
	return k, ok && ref.UserID != 0 && k.UserID == ref.UserID
}

// DeleteAPIKey implements [account.Tx].
func (t *Tx) DeleteAPIKey(_ context.Context, ref access.KeyRef) error {
	k, ok := t.ownedKey(ref)
	if !ok {
		return account.ErrNotFound
	}
	t.deleteKey(k.ID)
	return nil
}

func (t *Tx) deleteUserKeys(userID int64) []int64 {
	ids := []int64{}
	for _, id := range slices.Sorted(maps.Keys(t.S.Keys)) {
		if t.S.Keys[id].UserID == userID {
			ids = append(ids, id)
			t.deleteKey(id)
		}
	}
	return ids
}

// DeleteUserAPIKeys implements [account.Tx].
func (t *Tx) DeleteUserAPIKeys(_ context.Context, userID int64) ([]int64, error) {
	return t.deleteUserKeys(userID), nil
}

// touch applies rule 21 to a key and reports whether it wrote.
func (t *Tx) touch(keyID int64, hash access.Hash, at time.Time) bool {
	k, ok := t.S.Keys[keyID]
	if !ok || !k.KeyHash.Equal(hash) || !at.After(k.LastUsedAt) {
		return false
	}
	k.LastUsedAt = at
	t.S.Keys[keyID] = k
	return true
}

// TouchAPIKey implements [account.Tx].
func (t *Tx) TouchAPIKey(_ context.Context, keyID int64, hash access.Hash, at time.Time) error {
	t.touch(keyID, hash, at)
	return nil
}

// UpdateAPIKeySecret implements [account.Tx].
func (t *Tx) UpdateAPIKeySecret(_ context.Context, ref access.KeyRef, sec access.KeySecret) error {
	k, ok := t.ownedKey(ref)
	if !ok {
		return account.ErrNotFound
	}
	if err := t.keyHashesFree(sec.KeyHash, sec.PreviousHash, k.ID); err != nil {
		return err
	}
	t.UnindexKey(k.ID)
	k.KeyHash, k.KeyPrefix, k.KeySuffix = sec.KeyHash, sec.KeyPrefix, sec.KeySuffix
	k.PreviousHash, k.PreviousUntil, k.LastUsedAt = sec.PreviousHash, sec.PreviousUntil, time.Time{}
	t.PutKey(&k)
	return nil
}

// UpdateAPIKeyLabel implements [account.Tx].
func (t *Tx) UpdateAPIKeyLabel(_ context.Context, ref access.KeyRef, label string) error {
	k, ok := t.ownedKey(ref)
	if !ok {
		return account.ErrNotFound
	}
	k.Label = label
	t.S.Keys[k.ID] = k
	return nil
}

// --- One-time tokens ---

// CreateOneTimeToken implements [account.Tx].
func (t *Tx) CreateOneTimeToken(_ context.Context, tok access.OneTimeToken) error { //nolint:gocritic // hugeParam: account.TokenStore's signature
	if tok.Hash.IsZero() {
		return errNoHash
	}
	key := tok.Hash.Key()
	if _, ok := t.S.Tokens[key]; ok {
		return ErrHashTaken
	}
	t.S.Tokens[key] = tok
	return nil
}

// OneTimeTokenByHash implements [account.Tx].
func (t *Tx) OneTimeTokenByHash(_ context.Context, hash access.Hash) (access.OneTimeToken, bool, error) {
	tok, ok := t.S.Tokens[hash.Key()]
	return tok, ok, nil
}

// consume deletes hash's token and returns it when it is live at now; it
// reports whether it deleted one.
func (t *Tx) consume(hash access.Hash, now time.Time) (tok access.OneTimeToken, found, deleted bool) {
	key := hash.Key()
	tok, ok := t.S.Tokens[key]
	if !ok {
		return access.OneTimeToken{}, false, false
	}
	delete(t.S.Tokens, key)
	if !tok.ExpiresAt.After(now) {
		return access.OneTimeToken{}, false, true
	}
	return tok, true, true
}

// ConsumeOneTimeToken implements [account.Tx].
func (t *Tx) ConsumeOneTimeToken(_ context.Context, hash access.Hash, now time.Time) (access.OneTimeToken, bool, error) {
	tok, found, _ := t.consume(hash, now)
	return tok, found, nil
}

// DeleteTokens removes every token match accepts and returns how many.
func (t *Tx) DeleteTokens(match func(access.OneTimeToken) bool) int {
	n := 0
	for key, tok := range t.S.Tokens {
		if match(tok) {
			delete(t.S.Tokens, key)
			n++
		}
	}
	return n
}

// DeleteOneTimeTokens implements [account.Tx].
func (t *Tx) DeleteOneTimeTokens(_ context.Context, purpose access.TokenPurpose) (int, error) {
	return t.DeleteTokens(func(tok access.OneTimeToken) bool { return tok.Purpose == purpose }), nil
}

// LiveOneTimeTokens implements [account.Tx].
func (t *Tx) LiveOneTimeTokens(_ context.Context, purposes []access.TokenPurpose, now time.Time) ([]access.OneTimeToken, error) {
	out := []access.OneTimeToken{}
	for _, tok := range t.S.Tokens {
		if slices.Contains(purposes, tok.Purpose) && tok.ExpiresAt.After(now) {
			out = append(out, tok)
		}
	}
	return out, nil
}

func (t *Tx) deleteIssuedBy(keyIDs []int64) int {
	return t.DeleteTokens(func(tok access.OneTimeToken) bool {
		return tok.IssuedByKey != 0 && slices.Contains(keyIDs, tok.IssuedByKey)
	})
}

// DeleteOneTimeTokensIssuedBy implements [account.Tx].
func (t *Tx) DeleteOneTimeTokensIssuedBy(_ context.Context, keyIDs []int64) (int, error) {
	return t.deleteIssuedBy(keyIDs), nil
}

// --- Second factors, temporary passwords and the SSO mode ---

// TOTPByUserID implements [account.Tx].
func (t *Tx) TOTPByUserID(_ context.Context, userID int64) (access.TOTP, bool, error) {
	rec, ok := t.S.TOTP[userID]
	return rec, ok, nil
}

// SetTOTP implements [account.Tx].
func (t *Tx) SetTOTP(_ context.Context, rec access.TOTP) error {
	t.S.TOTP[rec.UserID] = rec
	return nil
}

// DeleteTOTP implements [account.Tx].
func (t *Tx) DeleteTOTP(_ context.Context, userID int64) error {
	delete(t.S.TOTP, userID)
	return nil
}

// ListTOTP implements [account.Tx].
func (t *Tx) ListTOTP(_ context.Context, afterUserID int64, limit int) ([]access.TOTP, error) {
	if limit < 1 {
		return nil, ErrLimit
	}
	out := []access.TOTP{}
	for _, id := range slices.Sorted(maps.Keys(t.S.TOTP)) {
		if id > afterUserID && len(out) < limit {
			out = append(out, t.S.TOTP[id])
		}
	}
	return out, nil
}

// RecoveryCodeByUserID implements [account.Tx].
func (t *Tx) RecoveryCodeByUserID(_ context.Context, userID int64) (access.RecoveryCode, bool, error) {
	rec, ok := t.S.Recovery[userID]
	return rec, ok, nil
}

// SetRecoveryCode implements [account.Tx].
func (t *Tx) SetRecoveryCode(_ context.Context, rec access.RecoveryCode) error {
	t.S.Recovery[rec.UserID] = rec
	return nil
}

// DeleteRecoveryCode implements [account.Tx].
func (t *Tx) DeleteRecoveryCode(_ context.Context, userID int64) error {
	delete(t.S.Recovery, userID)
	return nil
}

// TemporaryPasswordByUserID implements [account.Tx].
func (t *Tx) TemporaryPasswordByUserID(_ context.Context, userID int64) (access.TemporaryPassword, bool, error) {
	rec, ok := t.S.Temporary[userID]
	return rec, ok, nil
}

// SetTemporaryPassword implements [account.Tx].
func (t *Tx) SetTemporaryPassword(_ context.Context, rec access.TemporaryPassword) error {
	t.S.Temporary[rec.UserID] = rec
	return nil
}

// DeleteTemporaryPassword implements [account.Tx].
func (t *Tx) DeleteTemporaryPassword(_ context.Context, userID int64) error {
	delete(t.S.Temporary, userID)
	return nil
}

// SSOMode implements [account.Tx].
func (t *Tx) SSOMode(context.Context) (account.SSOMode, bool, error) {
	return t.S.SSOMode, t.S.SSOSet, nil
}

// SetSSOMode implements [account.Tx].
func (t *Tx) SetSSOMode(_ context.Context, mode account.SSOMode) error {
	t.S.SSOMode, t.S.SSOSet = mode, true
	return nil
}

// SessionPolicy implements [account.Tx].
func (t *Tx) SessionPolicy(context.Context) (account.SessionPolicy, bool, error) {
	return t.S.Policy, t.S.PolicySet, nil
}

// SetSessionPolicy implements [account.Tx].
func (t *Tx) SetSessionPolicy(_ context.Context, p account.SessionPolicy) error {
	t.S.Policy, t.S.PolicySet = p, true
	return nil
}

// --- Key attributions ---

// CreateKeyAttribution implements [account.Tx].
func (t *Tx) CreateKeyAttribution(_ context.Context, a *access.KeyAttribution) error {
	id, err := nextID(&t.S.LastAttribution)
	if err != nil {
		return err
	}
	cp := a.Clone()
	cp.ID = id
	t.S.Attributions = append(t.S.Attributions, *cp)
	a.ID = id
	return nil
}

// ListKeyAttributions implements [account.Tx].
func (t *Tx) ListKeyAttributions(context.Context) ([]access.KeyAttribution, error) {
	out := make([]access.KeyAttribution, 0, len(t.S.Attributions))
	for i := range t.S.Attributions {
		out = append(out, *t.S.Attributions[i].Clone())
	}
	return out, nil
}

// --- Failure records ---

// AuthFailure implements [account.Tx].
func (t *Tx) AuthFailure(_ context.Context, ref account.FailureRef) (account.FailureCount, bool, error) {
	f, ok := t.S.Failures[ref]
	return f, ok, nil
}

// PutAuthFailure implements [account.Tx].
func (t *Tx) PutAuthFailure(_ context.Context, f account.FailureCount) error { //nolint:gocritic // hugeParam: account.FailureStore's signature
	t.S.Failures[f.FailureRef] = f
	return nil
}

// UnreportedLocks implements [account.Tx].
func (t *Tx) UnreportedLocks(context.Context) ([]account.FailureCount, error) {
	out := []account.FailureCount{}
	for _, f := range t.S.Failures {
		if f.Unreported {
			out = append(out, f)
		}
	}
	return out, nil
}

// DeleteAuthFailure implements [account.Tx].
func (t *Tx) DeleteAuthFailure(_ context.Context, ref account.FailureRef) error {
	delete(t.S.Failures, ref)
	return nil
}

// DeleteAuthFailures implements [account.Tx].
func (t *Tx) DeleteAuthFailures(_ context.Context, name string, methods []access.Method) error {
	for _, m := range methods {
		for _, trusted := range []bool{false, true} {
			delete(t.S.Failures, account.FailureRef{Name: name, Method: m, Trusted: trusted})
		}
	}
	return nil
}

func (t *Tx) prune(keep []string) int64 {
	var n int64
	for ref := range t.S.Failures {
		if !slices.Contains(keep, ref.Name) {
			delete(t.S.Failures, ref)
			n++
		}
	}
	return n
}

// PruneAuthFailures implements [account.Tx].
func (t *Tx) PruneAuthFailures(_ context.Context, keep []string) (int64, error) {
	return t.prune(keep), nil
}

// --- Security log ---

// CloneEntry returns a deep copy of e.
func CloneEntry(e *account.LogEntry) account.LogEntry {
	cp := *e
	cp.Event.SessionIDs = slices.Clone(e.Event.SessionIDs)
	return cp
}

// AppendLog implements [account.Tx].
func (t *Tx) AppendLog(_ context.Context, e *account.LogEntry) error {
	if !slices.Contains(account.LogClasses(), e.Class) {
		return errLogClass
	}
	if t.S.LastLog >= maxID {
		return errIDsExhausted
	}
	t.S.LastLog++
	cp := CloneEntry(e)
	cp.Event.Seq = t.S.LastLog
	l := t.S.Log[e.Class]
	l.Entries = append(l.Entries, cp)
	t.S.Log[e.Class] = l
	e.Event.Seq = cp.Event.Seq
	return nil
}

// ListLog implements [account.Tx].
func (t *Tx) ListLog(_ context.Context, r account.LogRange) ([]account.LogEntry, error) {
	if r.Limit < 1 {
		return nil, errLogLimit
	}
	out := []account.LogEntry{}
	for _, class := range account.LogClasses() {
		for i := range t.S.Log[class].Entries {
			e := &t.S.Log[class].Entries[i]
			if seq := e.Event.Seq; seq > r.AfterSeq && (r.BeforeSeq == 0 || seq < r.BeforeSeq) {
				out = append(out, CloneEntry(e))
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

// PruneLogEntries applies p to the copy and returns how many entries it removed.
func (t *Tx) PruneLogEntries(p account.LogPrune) (int, error) {
	switch {
	case p.Limit < 1:
		return 0, errLogLimit
	case p.Keep < 0, (p.Keep > 0) == !p.Before.IsZero():
		return 0, errLogCriterion
	}
	l, ok := t.S.Log[p.Class]
	if !ok {
		return 0, nil
	}
	var n int
	if p.Keep > 0 {
		n = min(p.Limit, max(len(l.Entries)-p.Keep, 0))
		l.Entries = l.Entries[n:]
		l.Evicted += uint64(n)
	} else {
		l.Entries = slices.DeleteFunc(l.Entries, func(e account.LogEntry) bool {
			if n < p.Limit && e.At.Before(p.Before) {
				n++
				return true
			}
			return false
		})
	}
	t.S.Log[p.Class] = l
	return n, nil
}

// PruneLog implements [account.Tx].
func (t *Tx) PruneLog(_ context.Context, p account.LogPrune) (int, error) {
	return t.PruneLogEntries(p)
}

// LogStats implements [account.Tx].
func (t *Tx) LogStats(context.Context) ([]account.LogClassStats, error) {
	out := []account.LogClassStats{}
	for _, class := range account.LogClasses() {
		if l, ok := t.S.Log[class]; ok {
			out = append(out, account.LogClassStats{Class: class, Count: len(l.Entries), Evicted: l.Evicted})
		}
	}
	return out, nil
}

// --- Sweeper ---

// Cleanup deletes up to limit sessions ValidateSession refuses, in session ID
// order, and returns their refs.
func (t *Tx) Cleanup(now time.Time, timeouts access.SessionTimeouts, limit int) []access.SessionRef {
	var expired []access.SessionRef
	for key := range t.S.Sessions {
		if s := t.S.Sessions[key]; access.ValidateSession(&s, timeouts, now) != nil {
			expired = append(expired, access.SessionRef{ID: s.ID, UserID: s.UserID})
		}
	}
	slices.SortFunc(expired, func(a, b access.SessionRef) int { return cmp.Compare(a.ID, b.ID) })
	expired = expired[:min(limit, len(expired))]
	for _, ref := range expired {
		t.DeleteSessionKey(t.S.SessionIDs[ref.ID])
	}
	return expired
}

// CleanupExpiredSessions deletes at most limit of the sessions
// [access.ValidateSession] refuses, in one snapshot swap, and returns their
// refs. It refuses a limit below 1 and a non-positive timeout.
func (m *Store) CleanupExpiredSessions(_ context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	switch {
	case limit < 1:
		return nil, ErrLimit
	case timeouts.Idle <= 0 || timeouts.Absolute <= 0:
		return nil, ErrTimeouts
	}
	var refs []access.SessionRef
	err := m.Write(func(tx *Tx) (bool, error) {
		refs = tx.Cleanup(now, timeouts, limit)
		return len(refs) > 0, nil
	})
	return refs, err
}

// CleanupExpiredOneTimeTokens deletes every token whose ExpiresAt is not
// after now.
func (m *Store) CleanupExpiredOneTimeTokens(_ context.Context, now time.Time) (int64, error) {
	var n int
	err := m.Write(func(tx *Tx) (bool, error) {
		n = tx.DeleteTokens(func(tok access.OneTimeToken) bool { return !tok.ExpiresAt.After(now) })
		return n > 0, nil
	})
	return int64(n), err
}

// ClearRetired zeroes the previous secret of up to limit keys, in key ID
// order, whose previous secret no longer verifies at now, and returns how
// many it cleared.
func (t *Tx) ClearRetired(now time.Time, limit int) int {
	n := 0
	for _, id := range slices.Sorted(maps.Keys(t.S.Keys)) {
		if n == limit {
			break
		}
		k := t.S.Keys[id]
		if k.PreviousHash.IsZero() || (now.Before(k.PreviousUntil) && k.LastUsedAt.IsZero()) {
			continue
		}
		t.UnindexKey(id)
		k.PreviousHash, k.PreviousUntil = access.Hash{}, time.Time{}
		t.PutKey(&k)
		n++
	}
	return n
}

// ClearRetiredAPIKeySecrets clears at most limit retired previous secrets in
// one snapshot swap. It refuses a limit below 1.
func (m *Store) ClearRetiredAPIKeySecrets(_ context.Context, now time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, ErrLimit
	}
	var n int
	err := m.Write(func(tx *Tx) (bool, error) {
		n = tx.ClearRetired(now, limit)
		return n > 0, nil
	})
	return n, err
}

// --- MemStore: reads load the snapshot, writes go through write ---

// CreateUser implements [account.UserStore].
func (m *Store) CreateUser(ctx context.Context, user *access.User) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.CreateUser(ctx, user) })
}

// CreateInitialUser implements [account.UserStore].
func (m *Store) CreateInitialUser(ctx context.Context, user *access.User) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.CreateInitialUser(ctx, user) })
}

// UserByID implements [account.UserStore].
func (m *Store) UserByID(ctx context.Context, id int64) (*access.User, bool, error) {
	return m.View().UserByID(ctx, id)
}

// UserByUsername implements [account.UserStore].
func (m *Store) UserByUsername(ctx context.Context, canonical string) (*access.User, bool, error) {
	return m.View().UserByUsername(ctx, canonical)
}

// UserByOIDC implements [account.UserStore].
func (m *Store) UserByOIDC(ctx context.Context, id access.OIDCIdentity) (*access.User, bool, error) {
	return m.View().UserByOIDC(ctx, id)
}

// UserByWebAuthnHandle implements [account.UserStore].
func (m *Store) UserByWebAuthnHandle(ctx context.Context, handle []byte) (*access.User, bool, error) {
	return m.View().UserByWebAuthnHandle(ctx, handle)
}

// ListUsers implements [account.UserStore].
func (m *Store) ListUsers(ctx context.Context) ([]access.User, error) {
	return m.View().ListUsers(ctx)
}

// UpdateUser implements [account.UserStore].
func (m *Store) UpdateUser(ctx context.Context, user *access.User) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.UpdateUser(ctx, user) })
}

// DeleteUser implements [account.UserStore].
func (m *Store) DeleteUser(ctx context.Context, id int64) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.DeleteUser(ctx, id) })
}

// UserCount implements [account.UserStore].
func (m *Store) UserCount(ctx context.Context) (int, error) { return m.View().UserCount(ctx) }

// UsersWaiting implements [account.UserStore].
func (m *Store) UsersWaiting(ctx context.Context, limit int) ([]access.User, error) {
	return m.View().UsersWaiting(ctx, limit)
}

// TOTPByUserID implements [account.SecondFactorStore].
func (m *Store) TOTPByUserID(ctx context.Context, userID int64) (access.TOTP, bool, error) {
	return m.View().TOTPByUserID(ctx, userID)
}

// SetTOTP implements [account.SecondFactorStore].
func (m *Store) SetTOTP(ctx context.Context, rec access.TOTP) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.SetTOTP(ctx, rec) })
}

// DeleteTOTP implements [account.SecondFactorStore].
func (m *Store) DeleteTOTP(ctx context.Context, userID int64) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.DeleteTOTP(ctx, userID) })
}

// ListTOTP implements [account.SecondFactorStore].
func (m *Store) ListTOTP(ctx context.Context, afterUserID int64, limit int) ([]access.TOTP, error) {
	return m.View().ListTOTP(ctx, afterUserID, limit)
}

// RecoveryCodeByUserID implements [account.SecondFactorStore].
func (m *Store) RecoveryCodeByUserID(ctx context.Context, userID int64) (access.RecoveryCode, bool, error) {
	return m.View().RecoveryCodeByUserID(ctx, userID)
}

// SetRecoveryCode implements [account.SecondFactorStore].
func (m *Store) SetRecoveryCode(ctx context.Context, rec access.RecoveryCode) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.SetRecoveryCode(ctx, rec) })
}

// DeleteRecoveryCode implements [account.SecondFactorStore].
func (m *Store) DeleteRecoveryCode(ctx context.Context, userID int64) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.DeleteRecoveryCode(ctx, userID) })
}

// TemporaryPasswordByUserID implements [account.TemporaryPasswordStore].
func (m *Store) TemporaryPasswordByUserID(ctx context.Context, userID int64) (access.TemporaryPassword, bool, error) {
	return m.View().TemporaryPasswordByUserID(ctx, userID)
}

// SetTemporaryPassword implements [account.TemporaryPasswordStore].
func (m *Store) SetTemporaryPassword(ctx context.Context, rec access.TemporaryPassword) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.SetTemporaryPassword(ctx, rec) })
}

// DeleteTemporaryPassword implements [account.TemporaryPasswordStore].
func (m *Store) DeleteTemporaryPassword(ctx context.Context, userID int64) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.DeleteTemporaryPassword(ctx, userID) })
}

// SSOMode implements [account.SSOModeStore].
func (m *Store) SSOMode(ctx context.Context) (account.SSOMode, bool, error) {
	return m.View().SSOMode(ctx)
}

// SetSSOMode implements [account.SSOModeStore].
func (m *Store) SetSSOMode(ctx context.Context, mode account.SSOMode) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.SetSSOMode(ctx, mode) })
}

// SessionPolicy implements [account.SessionPolicyStore].
func (m *Store) SessionPolicy(ctx context.Context) (account.SessionPolicy, bool, error) {
	return m.View().SessionPolicy(ctx)
}

// SetSessionPolicy implements [account.SessionPolicyStore].
func (m *Store) SetSessionPolicy(ctx context.Context, p account.SessionPolicy) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.SetSessionPolicy(ctx, p) })
}

// CreateSession implements [account.SessionStore].
func (m *Store) CreateSession(ctx context.Context, sess *access.Session) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.CreateSession(ctx, sess) })
}

// SessionByHash implements [account.SessionStore].
func (m *Store) SessionByHash(ctx context.Context, tokenHash access.Hash) (*access.Session, bool, error) {
	return m.View().SessionByHash(ctx, tokenHash)
}

// SessionsByUserID implements [account.SessionStore].
func (m *Store) SessionsByUserID(ctx context.Context, userID int64) ([]access.Session, error) {
	return m.View().SessionsByUserID(ctx, userID)
}

// UpdateSessionActivity keeps rule 21: an At not after the stored
// LastActivity, or a hash no session has, publishes nothing.
func (m *Store) UpdateSessionActivity(_ context.Context, tokenHash access.Hash, act access.SessionActivity) error {
	return m.Write(func(tx *Tx) (bool, error) { return tx.activity(tokenHash, act), nil })
}

// RotateSession implements [account.SessionStore].
func (m *Store) RotateSession(ctx context.Context, rot account.Rotation) error { //nolint:gocritic // hugeParam: account.SessionStore's signature
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.RotateSession(ctx, rot) })
}

// UpdateSessionLabel implements [account.SessionStore].
func (m *Store) UpdateSessionLabel(ctx context.Context, ref access.SessionRef, label string) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.UpdateSessionLabel(ctx, ref, label) })
}

// DeleteSession implements [account.SessionStore].
func (m *Store) DeleteSession(ctx context.Context, ref access.SessionRef) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.DeleteSession(ctx, ref) })
}

// DeleteSessionByHash implements [account.SessionStore].
func (m *Store) DeleteSessionByHash(ctx context.Context, tokenHash access.Hash) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.DeleteSessionByHash(ctx, tokenHash) })
}

// DeleteUserSessions implements [account.SessionStore].
func (m *Store) DeleteUserSessions(_ context.Context, userID int64, exceptID string) ([]string, error) {
	var ids []string
	err := m.Write(func(tx *Tx) (bool, error) {
		ids = tx.deleteUserSessions(userID, exceptID)
		return len(ids) > 0, nil
	})
	return ids, err
}

// CreatePasskey implements [account.PasskeyStore].
func (m *Store) CreatePasskey(ctx context.Context, cred *access.PasskeyCredential) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.CreatePasskey(ctx, cred) })
}

// PasskeysByUserID implements [account.PasskeyStore].
func (m *Store) PasskeysByUserID(ctx context.Context, userID int64) ([]access.PasskeyCredential, error) {
	return m.View().PasskeysByUserID(ctx, userID)
}

// UpdatePasskeyAfterLogin implements [account.PasskeyStore].
func (m *Store) UpdatePasskeyAfterLogin(ctx context.Context, userID int64, credID []byte, upd access.PasskeyLoginUpdate) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.UpdatePasskeyAfterLogin(ctx, userID, credID, upd) })
}

// RenamePasskey implements [account.PasskeyStore].
func (m *Store) RenamePasskey(ctx context.Context, ref access.PasskeyRef, name string) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.RenamePasskey(ctx, ref, name) })
}

// DeletePasskey implements [account.PasskeyStore].
func (m *Store) DeletePasskey(ctx context.Context, ref access.PasskeyRef) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.DeletePasskey(ctx, ref) })
}

// DeleteUserPasskeys implements [account.PasskeyStore].
func (m *Store) DeleteUserPasskeys(_ context.Context, userID int64) ([]int64, error) {
	var ids []int64
	err := m.Write(func(tx *Tx) (bool, error) {
		ids = tx.deleteUserPasskeys(userID)
		return len(ids) > 0, nil
	})
	return ids, err
}

// CreateAPIKey implements [account.KeyStore].
func (m *Store) CreateAPIKey(ctx context.Context, key *access.Key) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.CreateAPIKey(ctx, key) })
}

// APIKeyByHash implements [account.KeyStore].
func (m *Store) APIKeyByHash(ctx context.Context, hash access.Hash) (*access.Key, bool, error) {
	return m.View().APIKeyByHash(ctx, hash)
}

// ListAPIKeysByUserID implements [account.KeyStore].
func (m *Store) ListAPIKeysByUserID(ctx context.Context, userID int64) ([]access.Key, error) {
	return m.View().ListAPIKeysByUserID(ctx, userID)
}

// ListAPIKeys implements [account.KeyStore].
func (m *Store) ListAPIKeys(ctx context.Context) ([]access.Key, error) {
	return m.View().ListAPIKeys(ctx)
}

// DeleteAPIKey implements [account.KeyStore].
func (m *Store) DeleteAPIKey(ctx context.Context, ref access.KeyRef) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.DeleteAPIKey(ctx, ref) })
}

// DeleteUserAPIKeys implements [account.KeyStore].
func (m *Store) DeleteUserAPIKeys(_ context.Context, userID int64) ([]int64, error) {
	var ids []int64
	err := m.Write(func(tx *Tx) (bool, error) {
		ids = tx.deleteUserKeys(userID)
		return len(ids) > 0, nil
	})
	return ids, err
}

// TouchAPIKey keeps rule 21: an at not after the stored LastUsedAt, a hash
// other than the stored KeyHash, or an unknown key publishes nothing.
func (m *Store) TouchAPIKey(_ context.Context, keyID int64, hash access.Hash, at time.Time) error {
	return m.Write(func(tx *Tx) (bool, error) { return tx.touch(keyID, hash, at), nil })
}

// UpdateAPIKeySecret implements [account.KeyStore].
func (m *Store) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.UpdateAPIKeySecret(ctx, ref, sec) })
}

// UpdateAPIKeyLabel implements [account.KeyStore].
func (m *Store) UpdateAPIKeyLabel(ctx context.Context, ref access.KeyRef, label string) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.UpdateAPIKeyLabel(ctx, ref, label) })
}

// CreateOneTimeToken implements [account.TokenStore].
func (m *Store) CreateOneTimeToken(ctx context.Context, tok access.OneTimeToken) error { //nolint:gocritic // hugeParam: account.TokenStore's signature
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.CreateOneTimeToken(ctx, tok) })
}

// OneTimeTokenByHash implements [account.TokenStore].
func (m *Store) OneTimeTokenByHash(ctx context.Context, hash access.Hash) (access.OneTimeToken, bool, error) {
	return m.View().OneTimeTokenByHash(ctx, hash)
}

// ConsumeOneTimeToken implements [account.TokenStore].
func (m *Store) ConsumeOneTimeToken(_ context.Context, hash access.Hash, now time.Time) (access.OneTimeToken, bool, error) {
	var (
		tok   access.OneTimeToken
		found bool
	)
	err := m.Write(func(tx *Tx) (bool, error) {
		var deleted bool
		tok, found, deleted = tx.consume(hash, now)
		return deleted, nil
	})
	return tok, found, err
}

// DeleteOneTimeTokens implements [account.TokenStore].
func (m *Store) DeleteOneTimeTokens(_ context.Context, purpose access.TokenPurpose) (int, error) {
	var n int
	err := m.Write(func(tx *Tx) (bool, error) {
		n = tx.DeleteTokens(func(tok access.OneTimeToken) bool { return tok.Purpose == purpose })
		return n > 0, nil
	})
	return n, err
}

// LiveOneTimeTokens implements [account.TokenStore].
func (m *Store) LiveOneTimeTokens(ctx context.Context, purposes []access.TokenPurpose, now time.Time) ([]access.OneTimeToken, error) {
	return m.View().LiveOneTimeTokens(ctx, purposes, now)
}

// DeleteOneTimeTokensIssuedBy implements [account.TokenStore].
func (m *Store) DeleteOneTimeTokensIssuedBy(_ context.Context, keyIDs []int64) (int, error) {
	var n int
	err := m.Write(func(tx *Tx) (bool, error) {
		n = tx.deleteIssuedBy(keyIDs)
		return n > 0, nil
	})
	return n, err
}

// CreateKeyAttribution implements [account.AttributionStore].
func (m *Store) CreateKeyAttribution(ctx context.Context, a *access.KeyAttribution) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.CreateKeyAttribution(ctx, a) })
}

// ListKeyAttributions implements [account.AttributionStore].
func (m *Store) ListKeyAttributions(ctx context.Context) ([]access.KeyAttribution, error) {
	return m.View().ListKeyAttributions(ctx)
}

// AuthFailure implements [account.FailureStore].
func (m *Store) AuthFailure(ctx context.Context, ref account.FailureRef) (account.FailureCount, bool, error) {
	return m.View().AuthFailure(ctx, ref)
}

// PutAuthFailure implements [account.FailureStore].
func (m *Store) PutAuthFailure(ctx context.Context, f account.FailureCount) error { //nolint:gocritic // hugeParam: account.FailureStore's signature
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.PutAuthFailure(ctx, f) })
}

// UnreportedLocks implements [account.FailureStore].
func (m *Store) UnreportedLocks(ctx context.Context) ([]account.FailureCount, error) {
	return m.View().UnreportedLocks(ctx)
}

// DeleteAuthFailure implements [account.FailureStore].
func (m *Store) DeleteAuthFailure(ctx context.Context, ref account.FailureRef) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.DeleteAuthFailure(ctx, ref) })
}

// DeleteAuthFailures implements [account.FailureStore].
func (m *Store) DeleteAuthFailures(ctx context.Context, name string, methods []access.Method) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.DeleteAuthFailures(ctx, name, methods) })
}

// AppendLog implements [account.LogStore].
func (m *Store) AppendLog(ctx context.Context, e *account.LogEntry) error {
	return m.Write(func(tx *Tx) (bool, error) { return true, tx.AppendLog(ctx, e) })
}

// ListLog implements [account.LogStore] on the published snapshot.
func (m *Store) ListLog(ctx context.Context, r account.LogRange) ([]account.LogEntry, error) {
	return m.View().ListLog(ctx, r)
}

// PruneLog implements [account.LogStore].
func (m *Store) PruneLog(_ context.Context, p account.LogPrune) (int, error) {
	var n int
	err := m.Write(func(tx *Tx) (changed bool, err error) {
		n, err = tx.PruneLogEntries(p)
		return n > 0, err
	})
	return n, err
}

// LogStats implements [account.LogStore] on the published snapshot.
func (m *Store) LogStats(ctx context.Context) ([]account.LogClassStats, error) {
	return m.View().LogStats(ctx)
}

// PruneAuthFailures implements [account.FailureStore].
func (m *Store) PruneAuthFailures(_ context.Context, keep []string) (int64, error) {
	var n int64
	err := m.Write(func(tx *Tx) (bool, error) {
		n = tx.prune(keep)
		return n > 0, nil
	})
	return n, err
}
