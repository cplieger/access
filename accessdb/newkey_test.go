package accessdb_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessadmin"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/sqlitestore"
)

// keyWorld is the store of an app with one authenticator app sealed under the newest key, and
// the files of four keys: the app's newest, its one from before, that of another
// installation, and a damaged one.
type keyWorld struct {
	set  *sqlitestore.Set
	path string // where the app's key file belongs
	dir  string // the four files
}

func newKeyWorld(t *testing.T) *keyWorld {
	t.Helper()
	s, _ := newStoreB(t).(*accessdb.Store)
	v, _ := opened.Load(s)
	w := &keyWorld{set: v.(place).set, dir: t.TempDir(), path: filepath.Join(t.TempDir(), "app.key")}
	ctx := t.Context()
	var newest *sealed.Sealer
	for _, name := range []string{"other", "older", "newest"} {
		keys := openKey(t, filepath.Join(w.dir, name))
		if err := keys.Create(ctx); err != nil {
			t.Fatal(err)
		}
		if newest = keys.Sealer(); name == "other" {
			continue
		}
		if name == "older" {
			u := access.User{Username: "ann@home", WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: time.Now(), UpdatedAt: time.Now()}
			d := accesstest.Direct(s)
			if err := errors.Join(d.CreateUser(ctx, &u), d.SetTOTP(ctx, access.TOTP{UserID: u.ID, Sealed: "sealed", CreatedAt: time.Now()})); err != nil {
				t.Fatal(err)
			}
		} else {
			time.Sleep(2 * time.Millisecond) // a store tells keys apart by the millisecond it met them
		}
		if err := w.set.NewKey(ctx, newest); err != nil {
			t.Fatal(err)
		}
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
		"the_right_one":                          {"newest", "newest", there},
		"deleted":                                {"newest", "", gone},
		"damaged_since":                          {"newest", "damaged", gone},
		"another_installations_since":            {"newest", "other", gone},
		"an_older_copy_put_back":                 {"newest", "older", gone},
		"none_at_the_start":                      {"", "", made},
		"none_at_the_start_and_back":             {"", "newest", there},
		"another_installations_at_the_start":     {"other", "other", there},
		"another_installations_moved_away":       {"other", "", there},
		"the_older_one":                          {"older", "older", made},
		"the_older_one_deleted":                  {"older", "", gone},
		"the_older_one_and_the_newest_is_back":   {"older", "newest", there},
		"the_older_one_and_another_in_its_place": {"older", "other", gone},
		"damaged_at_the_start":                   {"damaged", "damaged", there},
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
			if err != nil {
				if string(after) != string(before) || k.Foreign || !k.Newer.IsZero() {
					t.Errorf("a refusal changed the file (%t) or the store's key (%+v)", string(after) != string(before), k)
				}
				return
			}
			if now, err := w.set.CheckKey(t.Context(), sealerAt(t, w.path)); err != nil || n != 1 || readErr != nil || now.Foreign || !now.Newer.IsZero() {
				t.Errorf("NewKey = %d stored values, the next start finds %+v, %v; want 1 and the key of the file", n, now, err)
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
