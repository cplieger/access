package fixturestore_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesstest/fixturestore"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/golist"
)

var (
	_ account.Store             = (*fixturestore.Store)(nil)
	_ access.AuthenticatorStore = (*fixturestore.Store)(nil)
)

var errRollback = errors.New("roll back")

func TestStoreContractNew(t *testing.T) {
	accesstest.StoreContract(t, func(*testing.T) account.Store { return fixturestore.New() }, accesstest.ContractConfig{})
}

// TestStoreContractOpen runs the contract over file-backed stores, its
// reopen cases (rules 14, 17, 20, 22, 26 and 27) across a Close and an Open
// of the same directory.
func TestStoreContractOpen(t *testing.T) {
	var dirs sync.Map // *fixturestore.Store to its directory
	open := func(t *testing.T, dir string) account.Store {
		t.Helper()
		s, err := fixturestore.Open(dir)
		if err != nil {
			t.Fatalf("Open(%s): %v", dir, err)
		}
		t.Cleanup(func() { _ = s.Close() })
		dirs.Store(s, dir)
		return s
	}
	accesstest.StoreContract(t, func(t *testing.T) account.Store { return open(t, t.TempDir()) }, accesstest.ContractConfig{
		Reopen: func(t *testing.T, old account.Store) account.Store {
			t.Helper()
			dir, ok := dirs.Load(old)
			if !ok {
				t.Fatalf("Reopen was given a %T this test did not open", old)
			}
			if err := old.(*fixturestore.Store).Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			return open(t, dir.(string))
		},
	})
}

func mustOpen(t *testing.T, dir string) *fixturestore.Store {
	t.Helper()
	s, err := fixturestore.Open(dir)
	if err != nil {
		t.Fatalf("Open(%s): %v", dir, err)
	}
	return s
}

func mustClose(t *testing.T, s *fixturestore.Store) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func appendEntry(t *testing.T, s account.Store, userID int64) uint64 {
	t.Helper()
	e := &account.LogEntry{At: time.UnixMilli(1_700_000_000_000).UTC(), Class: account.LogClassChange, Event: account.Event{Kind: account.EventUserCreated, UserID: userID}}
	if err := s.Update(t.Context(), func(tx account.Tx) error { return tx.AppendLog(t.Context(), e) }); err != nil {
		t.Fatalf("AppendLog: %v", err)
	}
	return e.Event.Seq
}

func userExists(t *testing.T, s account.Store, name string) bool {
	t.Helper()
	_, found, err := s.UserByUsername(t.Context(), name)
	if err != nil {
		t.Fatalf("UserByUsername(%q): %v", name, err)
	}
	return found
}

// A committed Update survives a Close and an Open, and the IDs and Seqs the
// reopened store hands out continue past the committed ones (rules 17, 22).
func TestReopenKeepsCommitted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := mustOpen(t, dir)
	alice := &access.User{Username: "alice", Role: access.RoleAdmin, Enabled: true, PasswordHash: access.NewHash("$argon2id$alice")}
	if err := s.CreateUser(t.Context(), alice); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	seq := appendEntry(t, s, alice.ID)
	mustClose(t, s)

	r := mustOpen(t, dir)
	defer mustClose(t, r)
	got, found, err := r.UserByID(t.Context(), alice.ID)
	if err != nil || !found {
		t.Fatalf("UserByID after the reopen: found %t, %v", found, err)
	}
	if got.Username != "alice" || !got.PasswordHash.Equal(alice.PasswordHash) {
		t.Errorf("after the reopen the user is %q with hash %q, want alice with her hash", got.Username, got.PasswordHash.Reveal())
	}
	bob := &access.User{Username: "bob", Role: access.RoleUser, Enabled: true}
	if err := r.CreateUser(t.Context(), bob); err != nil {
		t.Fatalf("CreateUser(bob): %v", err)
	}
	if bob.ID <= alice.ID {
		t.Errorf("bob's ID %d is not past alice's %d", bob.ID, alice.ID)
	}
	if next := appendEntry(t, r, bob.ID); next <= seq {
		t.Errorf("the reopened log's next Seq %d is not past %d", next, seq)
	}
}

// Every lookup and uniqueness rule (the store contract's rules 1 and 4)
// holds for records read back from the file: by username, identity-provider
// link, WebAuthn handle, session and key hash, one-time token hash and
// passkey credential ID.
func TestReopenKeepsLookups(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	s := mustOpen(t, dir)
	link := access.OIDCIdentity{Issuer: "https://idp.example", Subject: "alice"}
	alice := &access.User{Username: "alice", Role: access.RoleUser, Enabled: true, OIDC: link, WebAuthnHandle: []byte("alice-handle")}
	if err := s.CreateUser(ctx, alice); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	at := time.UnixMilli(1_700_000_000_000).UTC()
	sessHash, keyHash, tokHash := access.NewHash("session-hash"), access.NewHash("key-hash"), access.NewHash("token-hash")
	cred := []byte("credential-id")
	for name, err := range map[string]error{
		"CreateSession":      s.CreateSession(ctx, &access.Session{ID: "s1", TokenHash: sessHash, UserID: alice.ID, CreatedAt: at, LastActivity: at}),
		"CreateAPIKey":       s.CreateAPIKey(ctx, &access.Key{KeyHash: keyHash, UserID: alice.ID, CreatedAt: at}),
		"CreateOneTimeToken": s.CreateOneTimeToken(ctx, access.OneTimeToken{Hash: tokHash, Purpose: access.PurposeInvite, CreatedAt: at, ExpiresAt: at.Add(time.Hour)}),
		"CreatePasskey":      s.CreatePasskey(ctx, &access.PasskeyCredential{CredentialID: cred, UserID: alice.ID, RawFlags: 1, CreatedAt: at}),
	} {
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	mustClose(t, s)

	r := mustOpen(t, dir)
	defer mustClose(t, r)
	found := map[string]func() (bool, error){
		"UserByUsername": func() (bool, error) { _, ok, err := r.UserByUsername(ctx, "alice"); return ok, err },
		"UserByOIDC":     func() (bool, error) { _, ok, err := r.UserByOIDC(ctx, link); return ok, err },
		"UserByWebAuthnHandle": func() (bool, error) {
			_, ok, err := r.UserByWebAuthnHandle(ctx, []byte("alice-handle"))
			return ok, err
		},
		"SessionByHash":      func() (bool, error) { _, ok, err := r.SessionByHash(ctx, sessHash); return ok, err },
		"APIKeyByHash":       func() (bool, error) { _, ok, err := r.APIKeyByHash(ctx, keyHash); return ok, err },
		"OneTimeTokenByHash": func() (bool, error) { _, ok, err := r.OneTimeTokenByHash(ctx, tokHash); return ok, err },
	}
	for name, lookup := range found {
		if ok, err := lookup(); err != nil || !ok {
			t.Errorf("%s after the reopen: found %t, %v", name, ok, err)
		}
	}
	for name, c := range map[string]struct {
		err  error
		want error
	}{
		"username": {r.CreateUser(ctx, &access.User{Username: "alice", Role: access.RoleUser, Enabled: true}), account.ErrUsernameTaken},
		"oidc":     {r.CreateUser(ctx, &access.User{Username: "other", Role: access.RoleUser, Enabled: true, OIDC: link}), account.ErrOIDCIdentityTaken},
		"passkey":  {r.CreatePasskey(ctx, &access.PasskeyCredential{CredentialID: cred, UserID: alice.ID, RawFlags: 1, CreatedAt: at}), account.ErrDuplicateCredential},
	} {
		if !errors.Is(c.err, c.want) {
			t.Errorf("a %s taken before the reopen: %v, want %v", name, c.err, c.want)
		}
	}
}

// Rule 5: an Update whose callback fails writes nothing, to memory or to
// the file.
func TestRolledBackNotPersisted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := mustOpen(t, dir)
	if err := s.CreateUser(t.Context(), &access.User{Username: "kept", Role: access.RoleUser, Enabled: true}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	err := s.Update(t.Context(), func(tx account.Tx) error {
		if err := tx.CreateUser(t.Context(), &access.User{Username: "dropped", Role: access.RoleUser, Enabled: true}); err != nil {
			return err
		}
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatalf("Update = %v, want the callback's error", err)
	}
	mustClose(t, s)
	r := mustOpen(t, dir)
	defer mustClose(t, r)
	if !userExists(t, r, "kept") {
		t.Error("the committed user is gone after the reopen")
	}
	if userExists(t, r, "dropped") {
		t.Error("the rolled-back user reached the file")
	}
}

func TestOpenRefusesDamagedFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := mustOpen(t, dir)
	if err := s.CreateUser(t.Context(), &access.User{Username: "alice", Role: access.RoleUser, Enabled: true}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	mustClose(t, s)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("the directory holds %d entries (%v), want the one store file", len(entries), err)
	}
	path := filepath.Join(dir, entries[0].Name())
	if err := os.WriteFile(path, []byte(`{"Users": [`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fixturestore.Open(dir); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("Open over a damaged file = %v, want an error naming %s", err, path)
	}
}

func TestOpenRefusesMissingDirectory(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "absent")
	if _, err := fixturestore.Open(dir); err == nil {
		t.Error("Open over a missing directory succeeded")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Open created %s (%v)", dir, err)
	}
}

// The file holds password and token hashes and sealed secrets, so only its
// owner reads it.
func TestFileIsPrivate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := mustOpen(t, dir)
	defer mustClose(t, s)
	if err := s.CreateUser(t.Context(), &access.User{Username: "alice", Role: access.RoleUser, Enabled: true}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("the directory holds %d entries (%v), want the one store file", len(entries), err)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("the store file's mode is %v, want 0600", mode)
	}
}

// After Close every write fails and changes nothing, so a store a reopen
// replaced cannot overwrite the file.
func TestCloseEndsWrites(t *testing.T) {
	t.Parallel()
	for name, mk := range map[string]func(t *testing.T) *fixturestore.Store{
		"new":  func(*testing.T) *fixturestore.Store { return fixturestore.New() },
		"open": func(t *testing.T) *fixturestore.Store { return mustOpen(t, t.TempDir()) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := mk(t)
			mustClose(t, s)
			if err := s.CreateUser(t.Context(), &access.User{Username: "late", Role: access.RoleUser, Enabled: true}); err == nil {
				t.Error("CreateUser after Close succeeded")
			}
			if err := s.Update(context.Background(), func(account.Tx) error { return nil }); err == nil {
				t.Error("Update after Close succeeded")
			}
			if userExists(t, s, "late") {
				t.Error("a write after Close was published")
			}
		})
	}
}

// A dev build may link the store, so its closure holds no testing package.
func TestImportsNoTesting(t *testing.T) {
	t.Parallel()
	for _, p := range golist.Deps(t, ".") {
		if p.ImportPath == "testing" || strings.HasPrefix(p.ImportPath, "testing/") {
			t.Errorf("fixturestore links %s", p.ImportPath)
		}
	}
}
