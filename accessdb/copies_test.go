package accessdb_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sqlitestore"
	"github.com/cplieger/go/sqlitestore/storetest"
)

var at = time.UnixMilli(1_800_000_000_123).UTC()

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// person makes a user with one of everything a user can have.
func person(t *testing.T, s account.Store, name string, rights []string, owner bool) *access.User {
	t.Helper()
	d, ctx := accesstest.Direct(s), t.Context()
	u := &access.User{
		CreatedAt: at, UpdatedAt: at, Username: name, ConfirmedAt: at, DisplayName: name, Rights: rights, Enabled: true,
		Owner: owner, PasswordHash: access.NewHash("password of " + name), WebAuthnHandle: []byte("handle of " + name),
		OIDC: access.OIDCIdentity{Issuer: "https://login.example", Subject: name}, RecoveryGeneration: 3,
	}
	check(t, d.CreateUser(ctx, u))
	check(t, d.CreateSession(ctx, &access.Session{
		TokenHash: access.NewHash("session of " + name), ID: "session-" + name, UserID: u.ID, AuthMethod: access.MethodPassword,
		CreatedAt: at, LastActivity: at, AuthTime: at, StepUpTime: at,
	}))
	check(t, d.CreateBrowser(ctx, access.Browser{ID: "browser-" + name, TokenHash: access.NewHash("browser of " + name), UserID: u.ID, FirstUsed: at, LastUsed: at}))
	check(t, d.CreatePasskey(ctx, &access.PasskeyCredential{
		CredentialID: []byte("credential of " + name), PublicKey: []byte{1}, AAGUID: []byte{2}, UserID: u.ID, CreatedAt: at, LastUsedAt: at, Discoverable: new(true),
	}))
	check(t, d.CreateAPIKey(ctx, &access.Key{
		KeyHash: access.NewHash("key of " + name), PreviousHash: access.NewHash("old key of " + name), Rights: []string{"write", "read"}, UserID: u.ID,
		CreatedAt: at, ExpiresAt: at, LastUsedAt: at, PreviousUntil: at,
	}))
	check(t, d.CreateOneTimeToken(ctx, access.OneTimeToken{
		Hash: access.NewHash("token of " + name), ID: "token-" + name, Purpose: access.PurposeInvite, CreatedAt: at, ExpiresAt: at,
	}))
	check(t, d.SetTOTP(ctx, access.TOTP{UserID: u.ID, Sealed: "sealed", CreatedAt: at}))
	check(t, d.SetRecoveryCode(ctx, access.RecoveryCode{UserID: u.ID, Hash: access.NewHash("code of " + name), CreatedAt: at}))
	check(t, d.SetTemporaryPassword(ctx, access.TemporaryPassword{UserID: u.ID, Hash: access.NewHash("temporary of " + name), CreatedAt: at, ExpiresAt: at}))
	check(t, d.SetProviderCheck(ctx, account.ProviderCheck{
		UserID: u.ID, Key: "sealed", KeyFrom: at, KeyUntil: at, SignedInAt: at, GoodAt: at, AskedAt: at, SilentSince: at,
	}))
	check(t, d.PutAuthFailure(ctx, account.FailureCount{Name: "name of " + name, Method: access.MethodPassword, LockedAt: at, Count: 1}))
	check(t, d.AppendLog(ctx, &account.LogEntry{
		At: at, IP: netip.MustParseAddr("192.0.2.1"), Class: account.LogClassChange, Event: account.Event{At: at, Kind: account.EventUserCreated, UserID: u.ID},
	}))
	check(t, d.SetSSOMode(ctx, account.SSOForLinked))
	check(t, d.SetSessionPolicy(ctx, account.SessionPolicy{Timeouts: access.SessionTimeouts{Idle: time.Hour, TrustedIdle: time.Hour}, RequireSecondFactor: true}))
	check(t, d.SetFactorOff(ctx, account.FactorOff{Since: time.Now(), First: time.Now(), Last: time.Now(), UserID: 1}))
	return u
}

func db(t *testing.T, s account.Store) (*sqlitestore.DB, place) {
	t.Helper()
	v, _ := opened.Load(s)
	p := v.(place)
	d, err := p.set.DB("app")
	check(t, err)
	return d, p
}

// TestBackupHoldsNoSecret: testdata/backup.txt says of each column whether a
// backup holds it. Only who there is may be in one, and nothing one
// signs in with.
func TestBackupHoldsNoSecret(t *testing.T) {
	s := newStore(t)
	person(t, s, "alice", nil, true)
	d, _ := db(t, s)
	storetest.Backup(t, d, filepath.Join("testdata", "backup.txt"))
}

// lose empties the folder of a closed store, as on a new server.
func lose(t *testing.T, p place) {
	t.Helper()
	files, err := os.ReadDir(p.cfg.Dir)
	check(t, err)
	for _, f := range files {
		check(t, os.RemoveAll(filepath.Join(p.cfg.Dir, f.Name())))
	}
}

// restoredInto makes a backup with alice an admin and bob on, changes both,
// and restores it, with or without what the running app has.
func restoredInto(t *testing.T, withoutToday bool) (accesstest.DirectStore, *access.User, *access.User) {
	t.Helper()
	s, ctx := newStore(t), t.Context()
	alice, bob := person(t, s, "alice", nil, true), person(t, s, "bob", []string{"write", "read"}, false)
	d, p := db(t, s)
	file := filepath.Join(t.TempDir(), "backup.db")
	check(t, d.Backup(ctx, file))
	now := accesstest.Direct(s)
	bob.Enabled = false
	check(t, now.UpdateUser(ctx, bob))
	alice.PasswordHash = access.NewHash("the new password")
	check(t, now.UpdateUser(ctx, alice))
	person(t, s, "carol", []string{"write", "read"}, false)
	check(t, p.set.Close(ctx))
	if withoutToday {
		lose(t, p)
	}
	check(t, sqlitestore.Restore(ctx, p.cfg, sqlitestore.Restoring{File: "app", Backup: file}))
	return accesstest.Direct(open(t, p.cfg, sqlitestore.Open)), alice, bob
}

func TestRestoreLeavesTheAccountsOfToday(t *testing.T) {
	s, alice, bob := restoredInto(t, false)
	ctx := t.Context()
	if u, found, err := s.UserByID(ctx, bob.ID); err != nil || !found || u.Enabled {
		t.Errorf("bob, switched off since the backup = (%+v, %t, %v), want him off", u, found, err)
	}
	if u, found, err := s.UserByID(ctx, alice.ID); err != nil || !found || !u.PasswordHash.Equal(alice.PasswordHash) || !u.Owner {
		t.Errorf("alice = (%+v, %t, %v), want her password of today", u, found, err)
	}
	if n, err := s.UserCount(ctx); err != nil || n != 3 {
		t.Errorf("users = (%d, %v), want carol of today too", n, err)
	}
	for _, name := range []string{"alice", "bob", "carol"} {
		if _, found, err := s.SessionByHash(ctx, access.NewHash("session of "+name)); err != nil || !found {
			t.Errorf("the session of %s = (%t, %v), want it kept", name, found, err)
		}
		if _, found, err := s.BrowserByHash(ctx, access.NewHash("browser of "+name)); err != nil || !found {
			t.Errorf("the browser of %s = (%t, %v), want it kept", name, found, err)
		}
		if _, found, err := s.APIKeyByHash(ctx, access.NewHash("old key of "+name)); err != nil || !found {
			t.Errorf("the key of %s = (%t, %v), want it kept", name, found, err)
		}
	}
	if stats, err := s.LogStats(ctx); err != nil || len(stats) != 1 || stats[0].Count != 3 {
		t.Errorf("log = (%v, %v), want the three entries of today", stats, err)
	}
}

// TestRestoreWithoutTodayLetsNobodyIn: whoever puts a backup into an empty app lets
// nobody in with it. Everybody is off, and nobody is an admin.
func TestRestoreWithoutTodayLetsNobodyIn(t *testing.T) {
	s, _, _ := restoredInto(t, true)
	wantNobodyIn(t, s)
}

// TestRestoreIntoANewApp: an app installed again and started has a file with
// no user in it, which holds nothing to keep.
func TestRestoreIntoANewApp(t *testing.T) {
	old, ctx := newStore(t), t.Context()
	person(t, old, "alice", nil, true)
	person(t, old, "bob", []string{"write", "read"}, false)
	d, _ := db(t, old)
	// alice came by somebody, and bob's way cannot be read.
	for name, way := range map[string]string{"alice": `[{"user":7,"name":"root@home"},{"key":8}]`, "bob": `[{"user":7,"name":5}]`} {
		check(t, d.Save(ctx, func(ctx context.Context, tx *sqlitestore.Tx) error {
			_, err := tx.ExecContext(ctx, "update access_users set made_by = ? where username = ?", way, name)
			return err
		}))
	}
	file := filepath.Join(t.TempDir(), "backup.db")
	check(t, d.Backup(ctx, file))
	fresh := newStore(t)
	_, p := db(t, fresh)
	check(t, p.set.Close(ctx))
	check(t, sqlitestore.Restore(ctx, p.cfg, sqlitestore.Restoring{File: "app", Backup: file}))
	back := accesstest.Direct(open(t, p.cfg, sqlitestore.Open))
	wantNobodyIn(t, back)
	for name, want := range map[string][]access.Maker{"alice": {{UserID: 7, Name: "root@home"}, {KeyID: 8}}, "bob": nil} {
		if u, found, err := back.UserByUsername(ctx, name); err != nil || !found || !slices.Equal(u.MadeBy, want) {
			t.Errorf("%s came back as %+v, %v; want them to have come by %v", name, u, err, want)
		}
	}
}

// wantNobodyIn checks that s holds alice and bob of a backup, both off.
func wantNobodyIn(t *testing.T, s accesstest.DirectStore) {
	t.Helper()
	ctx := t.Context()
	users, err := s.ListUsers(ctx)
	if err != nil || len(users) != 2 {
		t.Fatalf("users = (%d, %v), want the two of the backup", len(users), err)
	}
	if mode, set, err := s.SSOMode(ctx); err != nil || set {
		t.Errorf("the mode of single sign-on came back as %v, %v; want none", mode, err)
	}
	if err := s.SetSSOMode(ctx, account.SSOAlongside); err != nil {
		t.Errorf("SetSSOMode after it = %v", err)
	}
	for i := range users {
		u := &users[i]
		if u.WaitingApproval || u.Enabled || u.Owner || len(u.Rights) != 0 || !u.PasswordHash.IsZero() {
			t.Errorf("%s came back as %+v, want off, no admin and nothing to sign in with", u.Username, u)
		}
		if len(u.WebAuthnHandle) != 64 || bytes.Equal(u.WebAuthnHandle, users[(i+1)%2].WebAuthnHandle) {
			t.Errorf("%s has the passkey handle %x, want a new one of 64 bytes", u.Username, u.WebAuthnHandle)
		}
		if age := time.Since(u.CreatedAt); age < 0 || age > time.Minute {
			t.Errorf("%s was made %v, want at the restore", u.Username, u.CreatedAt)
		}
		if u.OIDC.Subject != u.Username || u.ConfirmedAt.IsZero() {
			t.Errorf("%s came back without the address or the login service: %+v", u.Username, u)
		}
		if rows, err := s.SessionsByUserID(ctx, u.ID); err != nil || len(rows) != 0 {
			t.Errorf("sessions of %s = (%d, %v), want none", u.Username, len(rows), err)
		}
		if rows, err := s.BrowsersByUserID(ctx, u.ID); err != nil || len(rows) != 0 {
			t.Errorf("browsers of %s = (%d, %v), want none", u.Username, len(rows), err)
		}
	}
}

// updatedAndBack is what bob, who was there before an update, and the store
// look like after going back from it, with carol made since and bob switched
// off. more is a step the update brings to access's own tables.
func updatedAndBack(t *testing.T, more ...sqlitestore.Step) (accesstest.DirectStore, *access.User) {
	t.Helper()
	s, ctx := newStore(t), t.Context()
	bob := person(t, s, "bob", []string{"write", "read"}, false)
	_, p := db(t, s)
	check(t, p.set.Close(ctx))
	next, part := p.cfg, accessdb.Part()
	next.Version = "2"
	part.Steps = append(part.Steps, more...)
	next.Files = []sqlitestore.File{{Name: "app", Parts: []sqlitestore.Part{part, {Name: "app", Steps: []sqlitestore.Step{{SQL: "create table more(id integer primary key) strict"}}}}}}
	newer := open(t, next, sqlitestore.Open)
	person(t, newer, "carol", []string{"write", "read"}, false)
	off := *bob
	off.Enabled = false
	check(t, accesstest.Direct(newer).UpdateUser(ctx, &off))
	_, q := db(t, newer)
	check(t, q.set.Close(ctx))
	err := sqlitestore.Back(ctx, p.cfg, "")
	if more != nil { // today's accounts would be lost, and a person agrees to that
		if !errors.Is(err, sqlitestore.ErrToday) {
			t.Fatalf("Back past an update of the accounts = %v, want ErrToday", err)
		}
		err = sqlitestore.Back(ctx, p.cfg, "", "app")
	}
	check(t, err)
	return accesstest.Direct(open(t, p.cfg, sqlitestore.Open)), bob
}

// TestBackKeepsTheAccountsOfToday: an update that left access's tables as they
// were is taken back without the accounts, so a user switched off since stays off.
func TestBackKeepsTheAccountsOfToday(t *testing.T) {
	s, bob := updatedAndBack(t)
	if u, found, err := s.UserByID(t.Context(), bob.ID); err != nil || !found || u.Enabled {
		t.Errorf("bob, switched off since the update = (%+v, %t, %v), want him off", u, found, err)
	}
	if n, err := s.UserCount(t.Context()); err != nil || n != 2 {
		t.Errorf("users = (%d, %v), want carol of today too", n, err)
	}
}

// TestBackFromAnUpdateOfTheAccountsEndsSignIns: the version before cannot read
// today's accounts then, so they are those from before the update.
func TestBackFromAnUpdateOfTheAccountsEndsSignIns(t *testing.T) {
	before, bob := updatedAndBack(t, sqlitestore.Step{SQL: "create table access_more(id integer primary key) strict"})
	ctx := t.Context()
	if n, err := before.UserCount(ctx); err != nil || n != 1 {
		t.Errorf("users = (%d, %v), want the one from before the update", n, err)
	}
	if rows, err := before.SessionsByUserID(ctx, bob.ID); err != nil || len(rows) != 0 {
		t.Errorf("sessions = (%d, %v), want none", len(rows), err)
	}
	if rows, err := before.BrowsersByUserID(ctx, bob.ID); err != nil || len(rows) != 0 {
		t.Errorf("browsers = (%d, %v), want none: one forgotten since would be known again", len(rows), err)
	}
	if _, found, err := before.TemporaryPasswordByUserID(ctx, bob.ID); err != nil || found {
		t.Errorf("temporary password found = (%t, %v), want it gone", found, err)
	}
	if _, found, err := before.OneTimeTokenByHash(ctx, access.NewHash("token of bob")); err != nil || found {
		t.Errorf("invite found = (%t, %v), want it gone", found, err)
	}
	if _, found, err := before.APIKeyByHash(ctx, access.NewHash("key of bob")); err != nil || !found {
		t.Errorf("key found = (%t, %v), want it kept", found, err)
	}
	last, err := before.ListLog(ctx, account.LogRange{Limit: 1, Descending: true})
	if err != nil || len(last) != 1 || last[0].Event.Kind != account.EventAccountsRestored {
		t.Errorf("the newest entry = (%+v, %v), want the one of the older accounts", last, err)
	}
}

// TestBackFromAResetBringsTheAccounts: an owner who has emptied the accounts by
// mistake goes back to them, with what the app keeps for each user.
func TestBackFromAResetBringsTheAccounts(t *testing.T) {
	s, cfg := withNotes(t)
	ctx := t.Context()
	alice := person(t, s, "alice", nil, true)
	note(t, s, alice.ID)
	_, p := db(t, s)
	check(t, p.set.Close(ctx))
	check(t, sqlitestore.Reset(ctx, cfg, "app"))
	empty := open(t, cfg, sqlitestore.Open)
	if n, err := accesstest.Direct(empty).UserCount(ctx); err != nil || n != 0 {
		t.Fatalf("users after the reset = (%d, %v), want none", n, err)
	}
	_, p = db(t, empty)
	check(t, p.set.Close(ctx))

	check(t, sqlitestore.Back(ctx, cfg, ""))
	back := open(t, cfg, sqlitestore.Open)
	d := accesstest.Direct(back)
	if u, found, err := d.UserByID(ctx, alice.ID); err != nil || !found || !u.Enabled || !u.Owner || u.PasswordHash.IsZero() {
		t.Errorf("alice after going back = (%+v, %t, %v), want her as before the reset", u, found, err)
	}
	if n := notesOf(t, back, alice.ID); n != 1 {
		t.Errorf("notes of alice = %d, want the one from before", n)
	}
	if rows, err := d.SessionsByUserID(ctx, alice.ID); err != nil || len(rows) != 0 {
		t.Errorf("sessions = (%d, %v), want none", len(rows), err)
	}
	last, err := d.ListLog(ctx, account.LogRange{Limit: 1, Descending: true})
	if err != nil || len(last) != 1 || last[0].Event.Kind != account.EventAccountsRestored {
		t.Errorf("the newest entry = (%+v, %v), want the one of the older accounts", last, err)
	}
}

const notesTable = "create table notes(id integer primary key, user_id integer not null references access_users(id) on delete cascade, text text not null) strict"

// withNotes is a store beside a table of the app whose rows belong to a user.
func withNotes(t *testing.T) (account.Store, sqlitestore.Config) {
	t.Helper()
	cfg := sqlitestore.Config{Dir: t.TempDir(), Version: "1", Files: []sqlitestore.File{{Name: "app", Parts: []sqlitestore.Part{
		accessdb.Part(), {Name: "app", Steps: []sqlitestore.Step{{SQL: notesTable}}},
	}}}}
	return open(t, cfg, sqlitestore.Create), cfg
}

func note(t *testing.T, s account.Store, userID int64) {
	t.Helper()
	d, _ := db(t, s)
	check(t, d.Save(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
		_, err := tx.ExecContext(ctx, "insert into notes(user_id, text) values(?, 'mine')", userID)
		return err
	}))
}

func notesOf(t *testing.T, s account.Store, userID int64) (n int) {
	t.Helper()
	d, _ := db(t, s)
	check(t, d.Read(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
		return tx.QueryRowContext(ctx, "select count(*) from notes where user_id = ?", userID).Scan(&n)
	}))
	return n
}

// TestTakingOverKeepsRowsOfUsersWhoStay: a restore, and going back from it,
// change the accounts under rows of the app that belong to them. Two users have
// changed names meanwhile, so one name is free only after the other moved.
func TestTakingOverKeepsRowsOfUsersWhoStay(t *testing.T) {
	s, cfg := withNotes(t)
	ctx := t.Context()
	alice, bob := person(t, s, "alice", nil, true), person(t, s, "bob", []string{"write", "read"}, false)
	gone := person(t, s, "gone", []string{"write", "read"}, false)
	note(t, s, alice.ID)
	note(t, s, gone.ID)
	d, p := db(t, s)
	file := filepath.Join(t.TempDir(), "backup.db")
	check(t, d.Backup(ctx, file))
	check(t, accesstest.Direct(s).DeleteUser(ctx, gone.ID))
	note(t, s, alice.ID)
	note(t, s, bob.ID)
	check(t, s.Update(ctx, func(tx account.Tx) error {
		a, b := *alice, *bob
		a.Username, b.Username = "moving", "alice"
		if err := errors.Join(tx.UpdateUser(ctx, &a), tx.UpdateUser(ctx, &b)); err != nil {
			return err
		}
		a.Username = "bob"
		return tx.UpdateUser(ctx, &a)
	}))
	check(t, p.set.Close(ctx))

	check(t, sqlitestore.Restore(ctx, cfg, sqlitestore.Restoring{File: "app", Backup: file}))
	restored := open(t, cfg, sqlitestore.Open)
	if a, b := notesOf(t, restored, alice.ID), notesOf(t, restored, bob.ID); a != 1 || b != 0 {
		t.Errorf("notes after the restore = %d of alice, %d of bob, want the one of the backup", a, b)
	}
	if n := notesOf(t, restored, gone.ID); n != 0 {
		t.Errorf("notes of a user deleted since the backup = %d, want none", n)
	}
	if u, found, err := accesstest.Direct(restored).UserByUsername(ctx, "alice"); err != nil || !found || u.ID != bob.ID {
		t.Errorf("the user named alice after the restore = (%+v, %t, %v), want bob, who took the name", u, found, err)
	}
	_, p = db(t, restored)
	check(t, p.set.Close(ctx))

	check(t, sqlitestore.Back(ctx, cfg, ""))
	back := open(t, cfg, sqlitestore.Open)
	if a, b := notesOf(t, back, alice.ID), notesOf(t, back, bob.ID); a != 2 || b != 1 {
		t.Errorf("notes after going back = %d of alice, %d of bob, want all three", a, b)
	}
}

// TestABackupSomebodyMadeBringsNoKey: a file that is no backup of this package
// can hold rows and columns a backup leaves out.
func TestABackupSomebodyMadeBringsNoKey(t *testing.T) {
	s, ctx := newStore(t), t.Context()
	alice := person(t, s, "alice", nil, true)
	off := person(t, s, "off", []string{"write", "read"}, false)
	off.Enabled = false
	check(t, accesstest.Direct(s).UpdateUser(ctx, off))
	d, p := db(t, s)
	file := filepath.Join(t.TempDir(), "backup.db")
	check(t, d.Backup(ctx, file))
	check(t, p.set.Close(ctx))
	made, err := sql.Open("sqlite", file)
	check(t, err)
	for _, q := range []string{
		"update access_users set password = 'mine', passkey_handle = x'01' where username = 'alice'",
		"insert into access_keys(id, user_id, label, prefix, suffix, rights, paused, paused_above, lineage) select 1, id, '', '', '', '[]', 0, 0, '[1]' from access_users where username = 'alice'",
		"insert into access_key_secrets(hash, key_id, previous) values('planted', 1, 0)",
		"update access_log_head set seq = 9223372036854775807",
		"insert into access_log(class, ip, actor_label, actor_user_agent, actor_key_suffix, actor_username, username, former_name, detail, kind, method, added, removed, session_ids, actor_user, actor_session, actor_key, actor_out_of_band, user_id, key_id, passkey_id, sso_mode, previous_sso_mode, browser_id, new_browser) values('change', '', '', '', '', '', '', '', 'planted', 'user_created', '', '[]', '[]', '[]', 0, '', 0, '', 0, 0, 0, 0, 0, '', 0)",
	} {
		_, err = made.ExecContext(ctx, q)
		check(t, err)
	}
	check(t, made.Close())
	lose(t, p)
	check(t, sqlitestore.Restore(ctx, p.cfg, sqlitestore.Restoring{File: "app", Backup: file}))
	now := accesstest.Direct(open(t, p.cfg, sqlitestore.Open))
	if _, found, err := now.APIKeyByHash(ctx, access.NewHash("planted")); err != nil || found {
		t.Errorf("the planted key = (%t, %v), want it gone", found, err)
	}
	if u, _, err := now.UserByID(ctx, alice.ID); err != nil || !u.PasswordHash.IsZero() || bytes.Equal(u.WebAuthnHandle, []byte{1}) || u.Enabled || u.WaitingApproval {
		t.Errorf("alice = (%+v, %v), want her off with nothing to sign in with", u, err)
	}
	if u, _, err := now.UserByID(ctx, off.ID); err != nil || u.WaitingApproval || u.Enabled {
		t.Errorf("the user who was off = (%+v, %v), want them off and not waiting", u, err)
	}
	log := wantRestoredEvent(t, now)
	if log.Seq > 1<<53-1 {
		t.Errorf("the log goes on at %d, want room left for more", log.Seq)
	}
}

// wantRestoredEvent checks that the whole log of s is the one entry that says
// that older accounts came back, and returns how far the log is.
func wantRestoredEvent(t *testing.T, s accesstest.DirectStore) account.LogHead {
	t.Helper()
	entries, err := s.ListLog(t.Context(), account.LogRange{Limit: 10})
	if err != nil || len(entries) != 1 || entries[0].Event.Kind != account.EventAccountsRestored || entries[0].Event.UserID != 0 {
		t.Fatalf("log = (%+v, %v), want the one entry of the restore", entries, err)
	}
	head, err := s.LogHead(t.Context())
	if err != nil || head.Seq != entries[0].Event.Seq {
		t.Errorf("LogHead = (%+v, %v), want it at that entry %d", head, err, entries[0].Event.Seq)
	}
	return head
}

// TestWhoFollowsTheLogMeetsARestore: a follower knows a place in the log of
// before. After a restore the accounts are the same people's, and another
// history says so each time.
func TestWhoFollowsTheLogMeetsARestore(t *testing.T) {
	s, ctx := newStore(t), t.Context()
	person(t, s, "alice", nil, true)
	d, p := db(t, s)
	file := filepath.Join(t.TempDir(), "backup.db")
	check(t, d.Backup(ctx, file))
	person(t, s, "bob", []string{"read"}, false)
	known, err := accesstest.Direct(s).LogHead(ctx)
	check(t, err)
	restore := func(withoutToday bool) accesstest.DirectStore {
		check(t, p.set.Close(ctx))
		if withoutToday {
			lose(t, p)
		}
		check(t, sqlitestore.Restore(ctx, p.cfg, sqlitestore.Restoring{File: "app", Backup: file}))
		s = open(t, p.cfg, sqlitestore.Open)
		_, p = db(t, s)
		return accesstest.Direct(s)
	}
	if got, err := restore(false).LogHead(ctx); err != nil || got != known {
		t.Errorf("LogHead after a restore beside today's file = (%+v, %v), want today's %+v", got, err, known)
	}
	first := wantRestoredEvent(t, restore(true))
	second := wantRestoredEvent(t, restore(true))
	if first.Epoch != known.Epoch || second.Epoch != known.Epoch {
		t.Errorf("the epochs after two restores = %q and %q, want %q", first.Epoch, second.Epoch, known.Epoch)
	}
	if first.History == known.History || second.History == known.History || second.History == first.History {
		t.Errorf("the histories = %q, then %q and %q, want another one after each restore", known.History, first.History, second.History)
	}
}

// TestAPreparedBackupRunsNothing: a backup with a trigger of its own, which
// would act while the accounts come back, is refused, and today's stay.
func TestAPreparedBackupRunsNothing(t *testing.T) {
	s, ctx := newStore(t), t.Context()
	alice := person(t, s, "alice", nil, true)
	d, p := db(t, s)
	file := filepath.Join(t.TempDir(), "backup.db")
	check(t, d.Backup(ctx, file))
	check(t, p.set.Close(ctx))
	made, err := sql.Open("sqlite", file)
	check(t, err)
	_, err = made.ExecContext(ctx, "create trigger mine after update on access_users when new.enabled = 0 begin update access_users set enabled = 1, owner = 1, password = 'mine' where id = new.id; end")
	check(t, err)
	check(t, made.Close())
	if err := sqlitestore.Restore(ctx, p.cfg, sqlitestore.Restoring{File: "app", Backup: file}); !errors.Is(err, sqlitestore.ErrForeign) {
		t.Errorf("Restore = %v, want ErrForeign", err)
	}
	now := accesstest.Direct(open(t, p.cfg, sqlitestore.Open))
	if u, found, err := now.UserByID(ctx, alice.ID); err != nil || !found || !u.PasswordHash.Equal(alice.PasswordHash) {
		t.Errorf("alice = (%+v, %t, %v), want her as she was", u, found, err)
	}
}

// TestRestoreBesideADamagedFile: the file of today has lost the row that counts
// the log. It is completed, and counts on from the entries it has.
func TestRestoreBesideADamagedFile(t *testing.T) {
	s, ctx := newStore(t), t.Context()
	person(t, s, "alice", nil, true)
	d, p := db(t, s)
	file := filepath.Join(t.TempDir(), "backup.db")
	check(t, d.Backup(ctx, file))
	before, err := accesstest.Direct(s).LogHead(ctx)
	check(t, err)
	check(t, d.Save(ctx, func(ctx context.Context, tx *sqlitestore.Tx) error {
		_, err := tx.ExecContext(ctx, "delete from access_log_head")
		return err
	}))
	check(t, p.set.Close(ctx))
	check(t, sqlitestore.Restore(ctx, p.cfg, sqlitestore.Restoring{File: "app", Backup: file}))
	now := accesstest.Direct(open(t, p.cfg, sqlitestore.Open))
	head, err := now.LogHead(ctx)
	if err != nil || head.Seq != before.Seq || head.History == before.History {
		t.Errorf("LogHead = (%+v, %v), want a new history that counts on from %d", head, err, before.Seq)
	}
	e := account.LogEntry{At: time.Now(), Class: account.LogClassChange, Event: account.Event{Kind: account.EventUserCreated, At: time.Now()}}
	if err := now.AppendLog(ctx, &e); err != nil || e.Event.Seq != before.Seq+1 {
		t.Errorf("the next entry = (%d, %v), want %d", e.Event.Seq, err, before.Seq+1)
	}
}

// TestRestoreOfAFileWithoutItsRows: a prepared file lacks the rows of which
// there is one each. The app works on.
func TestRestoreOfAFileWithoutItsRows(t *testing.T) {
	s, ctx := newStore(t), t.Context()
	person(t, s, "alice", nil, true)
	d, p := db(t, s)
	file := filepath.Join(t.TempDir(), "backup.db")
	check(t, d.Backup(ctx, file))
	check(t, p.set.Close(ctx))
	made, err := sql.Open("sqlite", file)
	check(t, err)
	_, err = made.ExecContext(ctx, "delete from access_log_head; delete from access_settings")
	check(t, err)
	check(t, made.Close())
	lose(t, p)
	check(t, sqlitestore.Restore(ctx, p.cfg, sqlitestore.Restoring{File: "app", Backup: file}))
	now := accesstest.Direct(open(t, p.cfg, sqlitestore.Open))
	if head := wantRestoredEvent(t, now); head.Epoch == "" || head.History == "" {
		t.Errorf("LogHead = %+v, want an epoch and a history", head)
	}
	check(t, now.SetSSOMode(ctx, account.SSOOnly))
	if mode, set, err := now.SSOMode(ctx); err != nil || !set || mode != account.SSOOnly {
		t.Errorf("a setting written afterwards = (%v, %t, %v), want it kept", mode, set, err)
	}
}

func TestAppRowsAndAccountsInOneSave(t *testing.T) {
	const notes = "create table notes(id integer primary key, user_id integer not null, text text not null) strict"
	d := storetest.DB(t, accessdb.Part(), sqlitestore.Part{Name: "app", Steps: []sqlitestore.Step{{SQL: notes}}})
	s, ctx := accessdb.New(d), t.Context()
	u := person(t, s, "alice", []string{"write", "read"}, false)
	count := func() (users, rows int) {
		check(t, d.Read(ctx, func(ctx context.Context, tx *sqlitestore.Tx) (err error) {
			users, err = accessdb.In(tx).UserCount(ctx)
			return errors.Join(err, tx.QueryRowContext(ctx, "select count(*) from notes").Scan(&rows))
		}))
		return users, rows
	}
	// The app's save, with an account in it.
	check(t, d.Save(ctx, func(ctx context.Context, tx *sqlitestore.Tx) error {
		if _, err := tx.ExecContext(ctx, "insert into notes(user_id, text) values(?, 'mine')", u.ID); err != nil {
			return err
		}
		return accessdb.In(tx).CreateUser(ctx, &access.User{Username: "bob", Rights: []string{"read"}})
	}))
	if users, rows := count(); users != 2 || rows != 1 {
		t.Fatalf("after a save of both: %d users, %d notes", users, rows)
	}
	// A save of accounts, with the app's rows in it, taken back whole.
	failed := errors.New("no")
	remove := func(end error) error {
		return s.Update(ctx, func(tx account.Tx) error {
			own, ok := accessdb.SQL(tx)
			if !ok {
				t.Fatal("SQL does not know its own transaction")
			}
			_, err := own.ExecContext(ctx, "delete from notes where user_id = ?", u.ID)
			return errors.Join(err, tx.DeleteUser(ctx, u.ID), end)
		})
	}
	if err := remove(failed); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if users, rows := count(); users != 2 || rows != 1 {
		t.Errorf("after a save taken back: %d users, %d notes, want both kept", users, rows)
	}
	check(t, remove(nil))
	if users, rows := count(); users != 1 || rows != 0 {
		t.Errorf("after the deletion: %d users, %d notes", users, rows)
	}
	if _, ok := accessdb.SQL(accesstest.Direct(accesstest.NewMemStore())); ok {
		t.Error("SQL took a transaction of another store for its own")
	}
}

// TestNumbersAreDrawn: numbers are drawn, so a new app never gives
// somebody the number another person has in an old copy (rule 6.10).
func TestNumbersAreDrawn(t *testing.T) {
	seen := map[int64]bool{}
	for range 3 {
		s := newStore(t)
		u := person(t, s, "alice", []string{"write", "read"}, false)
		if u.ID < 1<<20 || u.ID >= 1<<53 || seen[u.ID] {
			t.Errorf("number %d: small, too large for a browser, or given twice", u.ID)
		}
		seen[u.ID] = true
	}
}

// TestEachRequestFindsItsRowByAnIndex covers what runs at each request and
// what grows without a limit of its own.
func TestEachRequestFindsItsRowByAnIndex(t *testing.T) {
	d := storetest.DB(t, accessdb.Part())
	for table, query := range map[string]string{
		"access_sessions":    "select id from access_sessions where hash = ?",
		"access_browsers":    "select id from access_browsers where hash = ?",
		"access_users":       "select id from access_users where id = ?",
		"access_key_secrets": "select key_id from access_key_secrets where hash = ?",
		"access_failures":    "select count from access_failures where name = ? and method = ?",
		"access_log":         "select seq from access_log where seq > ? and seq < ? order by seq desc limit ?",
	} {
		args := map[string][]any{"access_log": {0, 10, 1}}[table]
		storetest.NoScan(t, d, table, query, args...)
	}
}

func TestDamagedValuesLetNobodyIn(t *testing.T) {
	s := newStore(t)
	person(t, s, "alice", []string{"write", "read"}, false)
	d, _ := db(t, s)
	check(t, d.Save(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
		_, err := tx.ExecContext(ctx, "update access_keys set rights = 'no list'")
		return err
	}))
	k, found, err := accesstest.Direct(s).APIKeyByHash(t.Context(), access.NewHash("key of alice"))
	if err == nil || found || k != nil {
		t.Errorf("a key with unreadable rights = (%v, %t, %v), want an error", k, found, err)
	}
}
