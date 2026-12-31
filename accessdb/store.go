package accessdb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sqlitestore"
)

var _ account.Store = (*Store)(nil)

// Store is the account.Store over one open file whose parts hold [Part].
type Store struct{ db *sqlitestore.DB }

// New returns the accounts in db.
func New(db *sqlitestore.DB) *Store { return &Store{db: db} }

// Update runs fn in one save of the file.
func (s *Store) Update(ctx context.Context, fn func(tx account.Tx) error) error {
	return s.save(ctx, func(t *tx) error { return fn(t) })
}

// View runs fn on one moment of the file. A write in it fails.
func (s *Store) View(ctx context.Context, fn func(tx account.Tx) error) error {
	return s.db.Read(ctx, func(_ context.Context, t *sqlitestore.Tx) error { return fn(&tx{t}) })
}

func (s *Store) save(ctx context.Context, fn func(t *tx) error) error {
	return s.db.Save(ctx, func(_ context.Context, t *sqlitestore.Tx) error { return fn(&tx{t}) })
}

// In returns the accounts inside a save or a read of the app's own, for the
// methods of account.Service that take a Tx, such as CheckRules. Change
// accounts through account.Service alone: what the app keeps of a user goes with
// them by a foreign key. The file is one whose parts hold [Part].
func In(t *sqlitestore.Tx) account.Tx { return &tx{t} }

// SQL returns the transaction t runs in, for the app's own rows beside a
// change of account, and false when t is not of this package.
func SQL(t account.Tx) (*sqlitestore.Tx, bool) {
	own, ok := t.(*tx)
	if !ok {
		return nil, false
	}
	return own.Tx, true
}

// Sealed is how many values in the file only the app's key opens: the secrets of the
// authenticator apps and the lasting keys of the login service. An app whose key file is
// not there asks before it makes a new key, and makes none while this is not zero: the
// old one may come back. A new key leaves the secrets as they are, so the old one still
// opens them, beside the new one in the ring of an [sealed.Sealer]. A lasting key that
// does not open goes when access would ask with it.
func Sealed(ctx context.Context, q sqlitestore.Queryer) (int64, error) {
	n, _, err := sqlitestore.One(ctx, q, scanInt, `select (select count(*) from access_totp where sealed <> '')
		+ (select count(*) from access_provider_checks where sealed <> '')`)
	return n, err
}

type tx struct{ *sqlitestore.Tx }

var (
	errLimit = errors.New("accessdb: a limit is 1 or more")
	errTaken = errors.New("accessdb: a hash or a number is there already")
	errEmpty = errors.New("accessdb: a hash or a number is missing")
)

// write runs a statement and returns how many rows it changed.
func (t *tx) write(ctx context.Context, query string, args ...any) (int64, error) {
	res, err := t.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// writeOne is write for a row that has to be there.
func (t *tx) writeOne(ctx context.Context, query string, args ...any) error {
	n, err := t.write(ctx, query, args...)
	if err == nil && n == 0 {
		err = account.ErrNotFound
	}
	return err
}

// exists says whether a query finds a row.
func (t *tx) exists(ctx context.Context, query string, args ...any) (bool, error) {
	_, found, err := sqlitestore.One(ctx, t, scanInt, query, args...)
	return found, err
}

func scanInt(r *sql.Rows) (n int64, err error) {
	err = r.Scan(&n)
	return n, err
}

func scanText(r *sql.Rows) (s string, err error) {
	err = r.Scan(&s)
	return s, err
}

// list is sqlitestore.All with an empty list for no row.
func list[T any](ctx context.Context, t *tx, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	all, err := sqlitestore.All(ctx, t, scan, query, args...)
	if all == nil && err == nil {
		all = []T{}
	}
	return all, err
}

func ms(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UnixMilli()
}

func hash(h access.Hash) any {
	if h.IsZero() {
		return nil
	}
	return h.Reveal()
}

func blob(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// asJSON writes a list of numbers or texts, for json_each and for reading.
func asJSON[T int64 | string | access.Method | access.TokenPurpose | access.Maker](list []T) string {
	b, _ := json.Marshal(list) // numbers and texts always encode
	return string(b)
}

// The readers of what ms, hash and asJSON wrote.
type (
	timeOf struct{ t *time.Time }
	hashOf struct{ h *access.Hash }
	listOf struct{ list any }
)

func (d timeOf) Scan(v any) error {
	n := sql.Null[int64]{}
	if err := n.Scan(v); err != nil {
		return err
	}
	*d.t = time.Time{}
	if n.Valid {
		*d.t = time.UnixMilli(n.V).UTC()
	}
	return nil
}

func (d hashOf) Scan(v any) error {
	s := sql.Null[string]{}
	if err := s.Scan(v); err != nil {
		return err
	}
	*d.h = access.Hash{}
	if s.Valid {
		*d.h = access.NewHash(s.V)
	}
	return nil
}

func (d listOf) Scan(v any) error {
	s, ok := v.(string)
	if !ok || json.Unmarshal([]byte(s), d.list) != nil {
		return errors.New("accessdb: a stored list cannot be read")
	}
	return nil
}
