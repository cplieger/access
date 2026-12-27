package account

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/cplieger/access"
)

// errNoEpoch is Epoch on a store whose install record lost its epoch.
var errNoEpoch = fmt.Errorf("%w: the store's install record holds no accounts epoch; restart the app, and account.New draws a new one", access.ErrAuthBackend)

// Epoch answers the store's accounts epoch, which New draws at the store's
// first open ([Install]). It reads the store each call, so a restored store
// answers its own epoch. ErrServiceClosed after Shutdown; an error matching
// access.ErrAuthBackend when the store holds no epoch.
func (s *Service) Epoch(ctx context.Context) (string, error) {
	if s.closed.Load() {
		return "", ErrServiceClosed
	}
	rec, err := read(ctx, s, func(tx Tx) (Install, error) {
		rec, _, err := tx.Install(ctx)
		return rec, err
	})
	switch {
	case err != nil:
		return "", err
	case rec.Epoch == "":
		return "", errNoEpoch
	}
	return rec.Epoch, nil
}

// drawEpoch writes a fresh epoch into the install record when it holds
// none, keeping the KeyID an app may have recorded first. The Update reads
// again, so two first opens racing keep one epoch.
func (s *Service) drawEpoch(ctx context.Context) error {
	stored := func(tx Tx) (Install, error) {
		rec, _, err := tx.Install(ctx)
		return rec, err
	}
	rec, err := read(ctx, s, stored)
	if err != nil || rec.Epoch != "" {
		return err
	}
	return s.update(ctx, func(tx Tx) error {
		rec, err := stored(tx)
		if err != nil || rec.Epoch != "" {
			return err
		}
		rec.Epoch = newEpoch()
		return tx.SetInstall(ctx, rec)
	})
}

func newEpoch() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error (Go 1.24)
	return hex.EncodeToString(b[:])
}

// LogHead answers the largest Seq the security log has committed, held or
// pruned since; 0 before any. A reader of the log places its reset and its
// discontinuity at it. ErrServiceClosed after Shutdown; a store error
// matches access.ErrAuthBackend.
func (s *Service) LogHead(ctx context.Context) (uint64, error) {
	if s.closed.Load() {
		return 0, ErrServiceClosed
	}
	return read(ctx, s, func(tx Tx) (uint64, error) { return tx.LogHead(ctx) })
}

// EndHead answers the Seq of the last end of sessions the security log
// committed (EventSessionRevoked or EventUserSessionsRevoked), held or
// pruned since; 0 before any. Only an end of sessions can end a delivery
// grant, so a sender gates on it rather than on LogHead. ErrServiceClosed
// after Shutdown; a store error matches access.ErrAuthBackend.
func (s *Service) EndHead(ctx context.Context) (uint64, error) {
	if s.closed.Load() {
		return 0, ErrServiceClosed
	}
	return read(ctx, s, func(tx Tx) (uint64, error) { return tx.EndHead(ctx) })
}
