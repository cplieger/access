package accessdb_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sqlitestore"
	"github.com/cplieger/go/sqlitestore/storetest"
)

// opened is the open set and the folder of each store made in a test.
var opened sync.Map

type place struct {
	set *sqlitestore.Set
	cfg sqlitestore.Config
}

func open(t testing.TB, cfg sqlitestore.Config, start func(context.Context, sqlitestore.Config) (*sqlitestore.Set, error)) *accessdb.Store {
	t.Helper()
	set, err := start(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = set.Close(context.Background()) })
	db, err := set.DB("app")
	if err != nil {
		t.Fatal(err)
	}
	s := accessdb.New(db)
	opened.Store(s, place{set, cfg})
	return s
}

func newStore(t *testing.T) account.Store {
	t.Helper()
	return newStoreB(t)
}

func newStoreB(t testing.TB) account.Store {
	t.Helper()
	return open(t, sqlitestore.Config{
		Dir: t.TempDir(), Version: "1", Files: []sqlitestore.File{{Name: "app", Parts: []sqlitestore.Part{accessdb.Part()}}},
	}, sqlitestore.Create)
}

func reopen(t *testing.T, old account.Store) account.Store {
	t.Helper()
	v, _ := opened.Load(old)
	p := v.(place)
	if err := p.set.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	return open(t, p.cfg, sqlitestore.Open)
}

func TestStoreContract(t *testing.T) {
	accesstest.StoreContract(t, newStore, accesstest.ContractConfig{Reopen: reopen})
}

func TestQueries(t *testing.T) {
	storetest.Queries(t, storetest.DB(t, accessdb.Part()), ".")
}

// TestSealed counts what only the app's key opens, so an app whose key file is gone knows
// whether a new one would cost anybody anything.
func TestSealed(t *testing.T) {
	s, _ := newStoreB(t).(*accessdb.Store)
	v, _ := opened.Load(s)
	db, err := v.(place).set.DB("app")
	if err != nil {
		t.Fatal(err)
	}
	want := func(n int64) {
		t.Helper()
		err := db.Read(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
			got, err := accessdb.Sealed(ctx, tx)
			if err == nil && got != n {
				t.Errorf("Sealed = %d, want %d", got, n)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	want(0)
	change := func(fn func(tx account.Tx) error) {
		t.Helper()
		if err := s.Update(t.Context(), fn); err != nil {
			t.Fatal(err)
		}
	}
	u := &access.User{Username: "alice@home", Enabled: true, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	change(func(tx account.Tx) error { return tx.CreateUser(t.Context(), u) })
	want(0)
	change(func(tx account.Tx) error {
		return tx.SetTOTP(t.Context(), access.TOTP{UserID: u.ID, Sealed: "sealed-sentinel", CreatedAt: time.Now()})
	})
	want(1)
	rec := account.ProviderCheck{UserID: u.ID, SignedInAt: time.Now(), GoodAt: time.Now()}
	change(func(tx account.Tx) error { return tx.SetProviderCheck(t.Context(), rec) })
	want(1) // with no lasting key there is nothing to open
	rec.Key = "sealed-sentinel"
	change(func(tx account.Tx) error { return tx.SetProviderCheck(t.Context(), rec) })
	want(2)
}
