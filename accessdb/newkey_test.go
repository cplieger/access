package accessdb_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessadmin"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/sqlitestore"
)

// keyWorld is the store of an app with an authenticator app sealed under its key from before
// and one under its newest, and the files that can lie in its place: either key alone, both
// while the key was changed, that of another installation, and a damaged one.
type keyWorld struct {
	set  *sqlitestore.Set
	path string // where the app's key file belongs
	dir  string // the files
}

func newKeyWorld(t *testing.T) *keyWorld {
	t.Helper()
	s, _ := newStoreB(t).(*accessdb.Store)
	v, _ := opened.Load(s)
	w := &keyWorld{set: v.(place).set, dir: t.TempDir(), path: filepath.Join(t.TempDir(), "app.key")}
	ctx := t.Context()
	seal := func(name string, by *sealed.Sealer) {
		t.Helper()
		text, err := by.SealAtRest("trial", []byte("made-up"))
		u := access.User{Username: name, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: time.Now(), UpdatedAt: time.Now()}
		if err == nil {
			err = accesstest.Direct(s).CreateUser(ctx, &u)
		}
		if err == nil {
			err = accesstest.Direct(s).SetTOTP(ctx, access.TOTP{UserID: u.ID, Sealed: text, CreatedAt: time.Now()})
		}
		if err == nil {
			err = w.set.NewKey(ctx, by)
		}
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond) // a store tells keys apart by the millisecond it met them
	}
	file := map[string]string{}
	for _, name := range []string{"other", "older", "newest"} {
		keys := openKey(t, filepath.Join(w.dir, name))
		if err := keys.Create(ctx); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(w.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if file[name] = string(b); name != "other" {
			seal(name+"@home", keys.Sealer())
		}
	}
	// While a key is changed its file has both, as docs/format.md of sealed says.
	_, old, _ := strings.Cut(file["older"], "current ")
	if err := os.WriteFile(filepath.Join(w.dir, "both"), []byte(file["newest"]+"previous "+old), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.dir, "damaged"), []byte("no key"), 0o600); err != nil {
		t.Fatal(err)
	}
	return w
}

func openKey(t *testing.T, path string) *sealed.KeyFile {
	t.Helper()
	keys, err := sealed.OpenKeyFile(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = keys.Close() })
	return keys
}

// put makes the file of that name the app's key file, and "" takes it away.
func (w *keyWorld) put(t *testing.T, name string) {
	t.Helper()
	if err := os.Remove(w.path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if name == "" {
		return
	}
	b, err := os.ReadFile(filepath.Join(w.dir, name))
	if err == nil {
		err = os.WriteFile(w.path, b, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// TestNewKey is the command for a lost key file, for each key that the app can have started
// with and each file that can lie there by then. A running app that alone has its key is never
// told to stop, and nothing is made or changed then.
func TestNewKey(t *testing.T) {
	t.Parallel()
	gone := func(err error) bool {
		e, ok := errors.AsType[*accessadmin.KeyGoneError](err)
		return ok && e.File != "" && errors.Is(err, accessadmin.ErrKeyGone)
	}
	there := func(err error) bool { return errors.Is(err, accessadmin.ErrKeyThere) }
	made := func(err error) bool { return err == nil }
	for name, tc := range map[string]struct {
		start, now string
		want       func(error) bool
	}{
		"the_right_one":               {"newest", "newest", there},
		"deleted":                     {"newest", "", gone},
		"damaged_since":               {"newest", "damaged", gone},
		"another_installations_since": {"newest", "other", gone},
		"an_older_copy_put_back":      {"newest", "older", gone},
		"half_changed":                {"both", "both", there},
		"half_changed_and_the_new_one_alone_back": {"both", "newest", gone},
		"half_changed_and_the_old_one_alone_back": {"both", "older", gone},
		"the_older_one_and_both_are_back":         {"older", "both", there},
		"none_at_the_start":                       {"", "", made},
		"none_at_the_start_and_back":              {"", "newest", there},
		"another_installations_at_the_start":      {"other", "other", there},
		"another_installations_moved_away":        {"other", "", there},
		"the_older_one":                           {"older", "older", made},
		"the_older_one_deleted":                   {"older", "", gone},
		"the_older_one_and_the_newest_is_back":    {"older", "newest", there},
		"the_older_one_and_another_in_its_place":  {"older", "other", gone},
		"damaged_at_the_start":                    {"damaged", "damaged", there},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newKeyWorld(t)
			w.put(t, tc.start)
			var keys *sealed.KeyFile
			if tc.start != "damaged" {
				keys = openKey(t, w.path)
			}
			w.put(t, tc.now)
			before, _ := os.ReadFile(w.path)
			n, err := accessdb.NewKey(w.set, keys, w.path)(t.Context())
			if !tc.want(err) {
				t.Fatalf("NewKey = %d, %v", n, err)
			}
			after, readErr := os.ReadFile(w.path)
			k, checkErr := w.set.CheckKey(t.Context(), sealerAt(t, filepath.Join(w.dir, "newest")))
			if checkErr != nil {
				t.Fatal(checkErr)
			}
			if k.Sealed != 2 {
				t.Errorf("%d values are left, want both", k.Sealed)
			}
			if err != nil {
				if string(after) != string(before) || k.Foreign || !k.Newer.IsZero() {
					t.Errorf("a refusal changed the file (%t) or the store's key (%+v)", string(after) != string(before), k)
				}
				return
			}
			if now, err := w.set.CheckKey(t.Context(), sealerAt(t, w.path)); err != nil || n != 2 || readErr != nil || now.Foreign || !now.Newer.IsZero() {
				t.Errorf("NewKey = %d stored values, the next start finds %+v, %v; want 2 and the key of the file", n, now, err)
			}
		})
	}
}

func sealerAt(t *testing.T, path string) *sealed.Opener {
	t.Helper()
	o, err := sealed.OpenKeyFileReadOnly(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// TestNewKeyFinishesWhatItBegan: the file is there and the store could not note its key. The
// next call goes on from there, and takes it for no other installation's.
func TestNewKeyFinishesWhatItBegan(t *testing.T) {
	t.Parallel()
	w := newKeyWorld(t)
	w.put(t, "")
	settle := accessdb.NewKey(w.set, openKey(t, w.path), w.path)
	if _, err := settle(untilThere{t.Context(), w.path}); err == nil {
		t.Fatal("the first call noted the key, so this tries nothing")
	}
	made, err := os.ReadFile(w.path)
	if err != nil {
		t.Fatalf("the first call made no file: %v", err)
	}
	if n, err := settle(t.Context()); err != nil || n != 2 {
		t.Errorf("the second call = %d, %v; want 2 values and the key noted", n, err)
	}
	if now, err := os.ReadFile(w.path); err != nil || string(now) != string(made) {
		t.Errorf("the second call changed the file (%v)", err)
	}
	if k, err := w.set.CheckKey(t.Context(), sealerAt(t, w.path)); err != nil || k.Foreign || !k.Newer.IsZero() {
		t.Errorf("the next start finds %+v, %v; want the key of the file", k, err)
	}
}

// TestNewKeyBesideABrokenStore: the disk that broke the store can have taken the key file too.
func TestNewKeyBesideABrokenStore(t *testing.T) {
	t.Parallel()
	for now, warned := range map[string]bool{"": true, "newest": false} {
		w := newKeyWorld(t)
		w.put(t, "newest")
		settle := accessdb.NewKey(w.set, openKey(t, w.path), w.path)
		w.put(t, now)
		if err := w.set.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := settle(t.Context()); err == nil || errors.Is(err, accessadmin.ErrKeyGone) != warned {
			t.Errorf("with %q in its place NewKey = %v; want the store's error, and key_file_gone: %t", now, err, warned)
		}
	}
}

// untilThere is over once a file is at path.
type untilThere struct {
	context.Context
	path string
}

func (c untilThere) Err() error {
	if _, err := os.Stat(c.path); err == nil {
		return context.Canceled
	}
	return c.Context.Err()
}

func (c untilThere) Done() <-chan struct{} {
	if c.Err() == nil {
		return c.Context.Done()
	}
	over := make(chan struct{})
	close(over)
	return over
}
