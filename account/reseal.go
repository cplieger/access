package account

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/sealed"
)

// ResealHook is access's part of a change of the app's key, for sealed.RotateInput:
// the secrets of the authenticator apps in st, which TOTPConfig.Sealer sealed.
// Pending names one that no key opens by its user, "access/totp/7". Reseal seals
// each in a write of its own that reads it anew, so the step a sign-in has spent
// meanwhile stays spent. A login service's lasting key is not among them: it is
// sealed again when it is used next, or its person signs in there once more.
func ResealHook(st Store) sealed.ResealHook {
	return sealed.ResealHook{
		Pending: func(ctx context.Context, in sealed.ResealInput) (sealed.ResealPending, error) {
			var p sealed.ResealPending
			err := eachTOTP(ctx, st, func(rec *access.TOTP) error {
				_, current, openErr := in.Sealer.OpenAtRest(totpPurpose(rec.UserID), rec.Sealed)
				switch {
				case errors.Is(openErr, sealed.ErrInvalid):
					p.Unopenable = append(p.Unopenable, "access/totp/"+strconv.FormatInt(rec.UserID, 10))
				case openErr != nil:
					return openErr
				case !current:
					p.Stale++
				}
				return nil
			})
			return p, err
		},
		Reseal: func(ctx context.Context, in sealed.ResealInput) (int, error) {
			n := 0
			err := eachTOTP(ctx, st, func(rec *access.TOTP) error {
				done, resealErr := resealTOTP(ctx, st, in.Sealer, rec.UserID)
				if done {
					n++
				}
				return resealErr
			})
			return n, err
		},
	}
}

// PendingCount is access's count for sealed.RetireInput: how many secrets in st
// still need the key before.
func PendingCount(st Store) sealed.PendingCount {
	hook := ResealHook(st)
	return func(ctx context.Context, in sealed.ResealInput) (int, error) {
		p, err := hook.Pending(ctx, in)
		return p.Stale, err
	}
}

// resealTOTP seals userID's secret again where the key before opens it.
func resealTOTP(ctx context.Context, st Store, s *sealed.Sealer, userID int64) (bool, error) {
	done := false
	err := st.Update(ctx, func(tx Tx) error {
		done = false
		rec, found, err := tx.TOTPByUserID(ctx, userID)
		if err != nil || !found {
			return err
		}
		secret, current, err := s.OpenAtRest(totpPurpose(userID), rec.Sealed)
		if current || errors.Is(err, sealed.ErrInvalid) {
			return nil
		}
		if err != nil {
			return err
		}
		if rec.Sealed, err = s.SealAtRest(totpPurpose(userID), secret); err != nil {
			return err
		}
		done = true
		return tx.SetTOTP(ctx, rec)
	})
	return done && err == nil, err
}

// eachTOTP calls do for every record in st, a page of MaxSweepBatch at a time.
func eachTOTP(ctx context.Context, st Store, do func(rec *access.TOTP) error) error {
	for after := int64(0); ; {
		var page []access.TOTP
		err := st.View(ctx, func(tx Tx) (err error) {
			page, err = tx.ListTOTP(ctx, after, MaxSweepBatch)
			return err
		})
		if err != nil {
			return fmt.Errorf("account: the authenticator apps: %w", err)
		}
		for i := range page {
			if err := do(&page[i]); err != nil {
				return fmt.Errorf("account: the authenticator app of user %d: %w", page[i].UserID, err)
			}
		}
		if len(page) < MaxSweepBatch {
			return nil
		}
		after = page[len(page)-1].UserID
	}
}
