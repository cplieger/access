package signin

import (
	"context"
	"testing"
	"time"

	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/go/sqlitestore"
)

func openSet(t *testing.T, cfg Config) (*Set, *sqlitestore.DB) {
	t.Helper()
	cfg.App, cfg.Title, cfg.ReadRight = "notes", "Notes", "settings"
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	files, err := sqlitestore.Create(t.Context(), sqlitestore.Config{Dir: t.TempDir(), Version: "1", Files: []sqlitestore.File{{Name: "app", Parts: []sqlitestore.Part{accessdb.Part(), s.Part()}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = files.Close(context.Background()) })
	db, err := files.DB("app")
	if err != nil {
		t.Fatal(err)
	}
	stop, err := s.Open(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return s, db
}

// A read that fails after a save is told to the caller alone: nobody reads
// again after it, so nobody may be kept out by it.
func TestALandingThatFailsKeepsNobodyOut(t *testing.T) {
	s, db := openSet(t, Config{})
	if err := db.Save(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
		_, err := tx.ExecContext(ctx, "alter table settings_sections rename to settings_away")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.landed(t.Context()); err == nil {
		t.Error("landed = nil, want the failed read")
	}
	if _, err := s.Rules(t.Context(), nil); err != nil {
		t.Errorf("Rules = %v after it, want the ones from before", err)
	}
}

// A landing waits for the one before it no longer than its time, and one that
// comes when the file is closed brings nothing back.
func TestALandingEnds(t *testing.T) {
	s, db := openSet(t, Config{})
	s.turn <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := s.landed(ctx); err == nil {
		t.Error("landed beside a load that does not end = nil, want the end of its time")
	}
	<-s.turn
	s.db.CompareAndSwap(db, nil)
	before := s.now.Load()
	if err := s.load(t.Context(), db); err == nil || s.now.Load() != before {
		t.Errorf("load of a file that is closed = %v, want an error and nothing changed", err)
	}
	s.db.Store(db)
}

// What the app keeps on the page itself is in force before the answer, and
// after the names and the times.
func TestTheAppsOwnLanding(t *testing.T) {
	ran := 0
	s, _ := openSet(t, Config{Landed: func(context.Context) error { ran++; return nil }})
	if err := s.landed(t.Context()); err != nil || ran != 1 {
		t.Errorf("landed = %v, the app's own ran %d times; want once", err, ran)
	}
}

// A save is judged by what the one before it left, also when the app does not go
// by that yet.
func TestASaveCatchesUp(t *testing.T) {
	var named []Address
	s, db := openSet(t, Config{Named: func(a Address) { named = append(named, a) }})
	s.turn <- struct{}{} // so that nothing follows the save by itself
	change := func(ctx context.Context, tx *sqlitestore.Tx) error {
		_, err := s.address.Change(ctx, tx, "test", func(v *Address) error { v.move("https://notes.example.org"); return nil })
		return err
	}
	if err := db.Save(t.Context(), change); err != nil {
		t.Fatal(err)
	}
	if got := s.now.Load().address.Address; got != "" {
		t.Fatalf("the app goes by %q already", got)
	}
	<-s.turn
	if err := db.Save(t.Context(), s.catchUp); err != nil {
		t.Fatal(err)
	}
	if got := s.now.Load().address.Address; got != "https://notes.example.org" || len(named) == 0 || named[len(named)-1].Address != got {
		t.Errorf("the next save is judged by the address %q, and the app was named %v; want the saved one", got, named)
	}
}
