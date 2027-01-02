package accessdb

import (
	"context"
	"errors"

	"github.com/cplieger/access/accessadmin"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/sqlitestore"
)

// NewKey is accessadmin.Config.NewKey for the app whose store is set and whose key file, at
// path, is keys: nil where the app could not open it at its start. Call it once, since its
// answer takes one call at a time. It makes a key where the app has none and no file is there,
// and goes on with one from before a change of the key that is. It changes nothing while the
// app has its key: accessadmin.ErrKeyThere where the file has it too, and an
// *accessadmin.KeyGoneError where the running app alone does.
func NewKey(set *sqlitestore.Set, keys *sealed.KeyFile, path string) func(context.Context) (int, error) {
	turn := make(chan struct{}, 1)
	settled := false // the app goes by keys, and the store does not know it yet
	return func(ctx context.Context) (int, error) {
		select {
		case turn <- struct{}{}:
			defer func() { <-turn }()
		case <-ctx.Done():
			return 0, ctx.Err()
		}
		if keys == nil {
			return 0, accessadmin.ErrKeyThere
		}
		k, err := set.CheckKey(ctx, keys.Sealer())
		if err != nil {
			return 0, errors.Join(lost(ctx, keys.Sealer().KeyIDs(), path), err)
		}
		if !settled {
			err = settle(ctx, set, k, keys, path)
		}
		if err != nil {
			return 0, err
		}
		settled = true
		if err := set.NewKey(ctx, keys.Sealer()); err != nil {
			return 0, err
		}
		settled = false
		return k.Sealed, nil
	}
}

// settle is nil once the app goes by keys, which k is about: a new key that it makes, or one
// from before a change whose file is the one at path.
func settle(ctx context.Context, set *sqlitestore.Set, k sqlitestore.Key, keys *sealed.KeyFile, path string) error {
	app := keys.Sealer().KeyIDs()
	switch {
	case k.Foreign:
		return accessadmin.ErrKeyThere
	case app.Current == "":
		err := keys.Create(ctx)
		if errors.Is(err, sealed.ErrKeyExists) { // put there since the start
			err = accessadmin.ErrKeyThere
		}
		return err
	}
	file, err := sealed.OpenKeyFileReadOnly(ctx, path)
	if err != nil {
		return &accessadmin.KeyGoneError{File: path}
	}
	there := file.KeyIDs()
	if !k.Newer.IsZero() && there != app { // is it the later one, back in its place?
		now, err := set.CheckKey(ctx, file)
		if err == nil && !now.Foreign && now.Newer.IsZero() {
			err = accessadmin.ErrKeyThere
		} else if err == nil {
			err = &accessadmin.KeyGoneError{File: path}
		}
		return err
	}
	if !hasAll(there, app) {
		return &accessadmin.KeyGoneError{File: path}
	}
	if k.Newer.IsZero() {
		return accessadmin.ErrKeyThere
	}
	return nil
}

// lost is the KeyGoneError of an app with the keys app, when the file at path has them not.
// It asks no store, which can be broken by the same disk.
func lost(ctx context.Context, app sealed.KeyIDs, path string) error {
	if app.Current == "" {
		return nil
	}
	if file, err := sealed.OpenKeyFileReadOnly(ctx, path); err == nil && hasAll(file.KeyIDs(), app) {
		return nil
	}
	return &accessadmin.KeyGoneError{File: path}
}

// hasAll reports whether a file with the keys there holds each key of the app: while a key is
// changed there are two, and values of both.
func hasAll(there, app sealed.KeyIDs) bool {
	has := func(id string) bool { return id == "" || id == there.Current || id == there.Previous }
	return has(app.Current) && has(app.Previous)
}
