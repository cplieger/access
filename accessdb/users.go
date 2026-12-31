package accessdb

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sqlitestore"
)

const userColumns = `id, username, confirmed_at, display_name, rights, made_by, coalesce(issuer, ''), coalesce(subject, ''), oidc_name, password,
	passkey_handle, coalesce(recovery_generation, 0), coalesce(grant_generation, 0), enabled, owner, waiting, coalesce(away, ''), created_at, updated_at`

func scanUser(r *sql.Rows) (u access.User, err error) {
	var recovery, grant int64
	err = r.Scan(&u.ID, &u.Username, timeOf{&u.ConfirmedAt}, &u.DisplayName, listOf{&u.Rights}, listOf{&u.MadeBy}, &u.OIDC.Issuer, &u.OIDC.Subject, &u.OIDCName, hashOf{&u.PasswordHash},
		&u.WebAuthnHandle, &recovery, &grant, &u.Enabled, &u.Owner, &u.WaitingApproval, &u.Away, timeOf{&u.CreatedAt}, timeOf{&u.UpdatedAt})
	u.RecoveryGeneration, u.GrantGeneration = uint64(recovery), uint64(grant) //nolint:gosec // G115: the same 64 bits both ways
	return u, err
}

func (t *tx) user(ctx context.Context, query string, args ...any) (*access.User, bool, error) {
	u, found, err := sqlitestore.One(ctx, t, scanUser, query, args...)
	if !found {
		return nil, false, err
	}
	return &u, true, nil
}

func identity(i access.OIDCIdentity) (issuer, subject any) {
	if i.IsZero() {
		return nil, nil
	}
	return i.Issuer, i.Subject
}

// claims refuses a name, an identity or a handle that somebody else has.
func (t *tx) claims(ctx context.Context, u *access.User) error {
	issuer, subject := identity(u.OIDC)
	for _, c := range []struct {
		taken error
		query string
		args  []any
	}{
		{account.ErrUsernameTaken, "select id from access_users where username = ? and id <> ?", []any{u.Username, u.ID}},
		{account.ErrOIDCIdentityTaken, "select id from access_users where issuer = ? and subject = ? and id <> ?", []any{issuer, subject, u.ID}},
		{errTaken, "select id from access_users where passkey_handle = ? and id <> ?", []any{blob(u.WebAuthnHandle), u.ID}},
	} {
		if found, err := t.exists(ctx, c.query, c.args...); err != nil || found {
			if err == nil {
				err = c.taken
			}
			return err
		}
	}
	return nil
}

// draw returns a random number from 1 to 2^53 - 1, which a browser reads
// without rounding.
func draw() int64 {
	var b [8]byte
	for {
		_, _ = rand.Read(b[:])                                         // never fails
		if n := int64(binary.LittleEndian.Uint64(b[:]) >> 11); n > 0 { //nolint:gosec // G115: 53 bits
			return n
		}
	}
}

// insert runs insert with a drawn number until one is free.
func (t *tx) insert(ctx context.Context, query string, args ...any) (int64, error) {
	for {
		id := draw()
		n, err := t.write(ctx, query, append([]any{id}, args...)...)
		if err != nil || n == 1 {
			return id, err
		}
	}
}

func (t *tx) CreateUser(ctx context.Context, u *access.User) error {
	other := *u
	other.ID = 0
	if err := t.claims(ctx, &other); err != nil {
		return err
	}
	issuer, subject := identity(u.OIDC)
	id, err := t.insert(ctx, `insert into access_users(id, username, confirmed_at, display_name, rights, made_by, issuer, subject, oidc_name, password,
		passkey_handle, recovery_generation, grant_generation, enabled, owner, waiting, away, created_at, updated_at)
		values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) on conflict(id) do nothing`,
		u.Username, ms(u.ConfirmedAt), u.DisplayName, asJSON(u.Rights), asJSON(u.MadeBy), issuer, subject, u.OIDCName, hash(u.PasswordHash), blob(u.WebAuthnHandle),
		int64(u.RecoveryGeneration), int64(u.GrantGeneration), u.Enabled, u.Owner, u.WaitingApproval, u.Away, ms(u.CreatedAt), ms(u.UpdatedAt)) //nolint:gosec // G115: the same 64 bits both ways
	if err == nil {
		u.ID = id
	}
	return err
}

func (t *tx) UserByID(ctx context.Context, id int64) (*access.User, bool, error) {
	return t.user(ctx, "select "+userColumns+" from access_users where id = ?", id)
}

func (t *tx) UserByUsername(ctx context.Context, canonical string) (*access.User, bool, error) {
	return t.user(ctx, "select "+userColumns+" from access_users where username = ?", canonical)
}

func (t *tx) UserByOIDC(ctx context.Context, i access.OIDCIdentity) (*access.User, bool, error) {
	issuer, subject := identity(i)
	return t.user(ctx, "select "+userColumns+" from access_users where issuer = ? and subject = ?", issuer, subject)
}

func (t *tx) UserByWebAuthnHandle(ctx context.Context, handle []byte) (*access.User, bool, error) {
	return t.user(ctx, "select "+userColumns+" from access_users where passkey_handle = ?", blob(handle))
}

func (t *tx) ListUsers(ctx context.Context) ([]access.User, error) {
	return list(ctx, t, scanUser, "select "+userColumns+" from access_users order by id")
}

func (t *tx) UsersWaiting(ctx context.Context, limit int) ([]access.User, error) {
	if limit < 1 {
		return nil, errLimit
	}
	return list(ctx, t, scanUser, "select "+userColumns+" from access_users where waiting order by created_at, id limit ?", limit)
}

func (t *tx) UserCount(ctx context.Context) (int, error) {
	n, _, err := sqlitestore.One(ctx, t, scanInt, "select count(*) from access_users")
	return int(n), err
}

func (t *tx) UpdateUser(ctx context.Context, u *access.User) error {
	if found, err := t.exists(ctx, "select id from access_users where id = ?", u.ID); err != nil || !found {
		if err == nil {
			err = account.ErrNotFound
		}
		return err
	}
	if err := t.claims(ctx, u); err != nil {
		return err
	}
	issuer, subject := identity(u.OIDC)
	return t.writeOne(ctx, `update access_users set username = ?, confirmed_at = ?, display_name = ?, rights = ?, made_by = ?, issuer = ?, subject = ?, oidc_name = ?,
		password = ?, passkey_handle = ?, recovery_generation = ?, grant_generation = ?, enabled = ?, owner = ?, waiting = ?, away = ?, created_at = ?, updated_at = ?
		where id = ?`,
		u.Username, ms(u.ConfirmedAt), u.DisplayName, asJSON(u.Rights), asJSON(u.MadeBy), issuer, subject, u.OIDCName, hash(u.PasswordHash), blob(u.WebAuthnHandle),
		int64(u.RecoveryGeneration), int64(u.GrantGeneration), u.Enabled, u.Owner, u.WaitingApproval, u.Away, ms(u.CreatedAt), ms(u.UpdatedAt), u.ID) //nolint:gosec // G115: the same 64 bits both ways
}

func (t *tx) DeleteUser(ctx context.Context, id int64) error {
	return t.writeOne(ctx, "delete from access_users where id = ?", id)
}
