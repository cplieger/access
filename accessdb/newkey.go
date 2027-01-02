package accessdb

import (
	"context"
	"errors"

	"github.com/cplieger/access/accessadmin"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/sqlitestore"
)

// NewKey is accessadmin.Config.NewKey for the app whose store is set and whose key file, at
// path, is keys: nil where the app could not open it at its start. It makes a key where the
// app has none and no file is there, and goes on with one from before a change of the key that
// is. It changes nothing while the app has its key: accessadmin.ErrKeyThere where the file has
// it too, and an *accessadmin.KeyGoneError where the running app alone does.
func NewKey(set *sqlitestore.Set, keys *sealed.KeyFile, path string) func(context.Context) (int, error) {
	return func(ctx context.Context) (int, error) {
		if keys == nil {
			return 0, accessadmin.ErrKeyThere
		}
		k, err := set.CheckKey(ctx, keys.Sealer())
		if err != nil {
			return 0, err
		}
		has := keys.Sealer().KeyIDs().Current
		switch {
		case k.Foreign:
			return 0, accessadmin.ErrKeyThere
		case has != "":
			err = onlyOlder(ctx, set, k, has, path)
		default:
			if err = keys.Create(ctx); errors.Is(err, sealed.ErrKeyExists) { // put there since the start
				err = accessadmin.ErrKeyThere
			}
		}
		if err != nil {
			return 0, err
		}
		return k.Sealed, set.NewKey(ctx, keys.Sealer())
	}
}

// onlyOlder is nil when has, the key that the app runs with, is one from before a change and
// its file is the one at path: then a person may go on with it.
func onlyOlder(ctx context.Context, set *sqlitestore.Set, k sqlitestore.Key, has, path string) error {
	file, err := sealed.OpenKeyFileReadOnly(ctx, path)
	if err != nil {
		return &accessadmin.KeyGoneError{File: path}
	}
	older := !k.Newer.IsZero()
	if ids := file.KeyIDs(); ids.Current == has || ids.Previous == has {
		if older {
			return nil
		}
		return accessadmin.ErrKeyThere
	}
	if older { // is it the later one, back in its place?
		if now, err := set.CheckKey(ctx, file); err != nil {
			return err
		} else if !now.Foreign && now.Newer.IsZero() {
			return accessadmin.ErrKeyThere
		}
	}
	return &accessadmin.KeyGoneError{File: path}
}
