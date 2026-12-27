package account

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/cplieger/access"
	"github.com/cplieger/go/sealed/v2"
)

// HolderName is access's holder name in go/sealed's RotateInput.Hooks and
// RetireInput.Pending.
const HolderName = "access.accounts"

// ResealHook is go/sealed's re-seal hook for the values access keeps in st
// sealed at rest on Config.Sealer: every TOTP secret and the failure key.
// The host command's rotate-key passes it under HolderName, with the app
// stopped. Pending names a value no key opens "totp/<user ID>", which the
// admin channel's second-factor reset clears, or "failure-key", which the
// app's next start draws again. Reseal re-seals each stale value in an
// Update of its own that reads it again, so it keeps a LastStep written
// since the page was read and skips a record deleted since.
func ResealHook(st Store) sealed.ResealHook {
	return sealed.ResealHook{
		Pending: func(ctx context.Context, in sealed.ResealInput) (sealed.ResealPending, error) {
			return pendingIn(ctx, st, in.Sealer)
		},
		Reseal: func(ctx context.Context, in sealed.ResealInput) (int, error) {
			return resealIn(ctx, st, in.Sealer)
		},
	}
}

// PendingCount is go/sealed's count for RetireKey of the values in st that
// need the previous key, as ResealHook's Pending counts them. The running
// app's admin retire passes it under HolderName.
func PendingCount(st Store) sealed.PendingCount {
	return func(ctx context.Context, in sealed.ResealInput) (int, error) {
		p, err := pendingIn(ctx, st, in.Sealer)
		return p.Stale, err
	}
}

// judge is a value's state under s: current reports the current key opens
// it, and an ErrInvalid open is unopenable.
func judge(s *sealed.Sealer, purpose sealed.Purpose, value string) (plain []byte, current, unopenable bool, err error) {
	plain, current, err = s.OpenAtRest(purpose, value)
	if errors.Is(err, sealed.ErrInvalid) {
		return nil, false, true, nil
	}
	return plain, current, false, err
}

func pendingIn(ctx context.Context, st Store, s *sealed.Sealer) (sealed.ResealPending, error) {
	var p sealed.ResealPending
	count := func(purpose sealed.Purpose, value, ref string) error {
		_, current, unopenable, err := judge(s, purpose, value)
		switch {
		case err != nil:
			return err
		case unopenable:
			p.Unopenable = append(p.Unopenable, ref)
		case !current:
			p.Stale++
		}
		return nil
	}
	err := eachTOTP(ctx, st, func(rec *access.TOTP) error {
		return count(totpPurpose(rec.UserID), rec.Sealed, "totp/"+strconv.FormatInt(rec.UserID, 10))
	})
	if err != nil {
		return sealed.ResealPending{}, err
	}
	v, found, err := st.FailureKey(ctx)
	if err == nil && found {
		err = count(failureKeyPurpose, v, "failure-key")
	}
	if err != nil {
		return sealed.ResealPending{}, fmt.Errorf("account: the failure key: %w", err)
	}
	return p, nil
}

func resealIn(ctx context.Context, st Store, s *sealed.Sealer) (int, error) {
	n := 0
	err := eachTOTP(ctx, st, func(page *access.TOTP) error {
		done, err := resealTOTP(ctx, st, s, page.UserID)
		if done {
			n++
		}
		return err
	})
	if err != nil {
		return n, err
	}
	done, err := resealFailureKey(ctx, st, s)
	if done {
		n++
	}
	if err != nil {
		return n, fmt.Errorf("account: the failure key: %w", err)
	}
	return n, nil
}

// resealTOTP re-seals userID's record in an Update that reads it again.
func resealTOTP(ctx context.Context, st Store, s *sealed.Sealer, userID int64) (bool, error) {
	done := false
	err := st.Update(ctx, func(tx Tx) error {
		done = false
		rec, found, err := tx.TOTPByUserID(ctx, userID)
		if err != nil || !found {
			return err
		}
		v, err := resealed(s, totpPurpose(userID), rec.Sealed)
		if err != nil || v == "" {
			return err
		}
		rec.Sealed = v
		done = true
		return tx.SetTOTP(ctx, rec)
	})
	return done && err == nil, err
}

func resealFailureKey(ctx context.Context, st Store, s *sealed.Sealer) (bool, error) {
	done := false
	err := st.Update(ctx, func(tx Tx) error {
		done = false
		stored, found, err := tx.FailureKey(ctx)
		if err != nil || !found {
			return err
		}
		v, err := resealed(s, failureKeyPurpose, stored)
		if err != nil || v == "" {
			return err
		}
		done = true
		return tx.SetFailureKey(ctx, v)
	})
	return done && err == nil, err
}

// resealed is value sealed again under s's current key, or "" when it is
// current already or opens under no key.
func resealed(s *sealed.Sealer, purpose sealed.Purpose, value string) (string, error) {
	plain, current, unopenable, err := judge(s, purpose, value)
	if err != nil || current || unopenable {
		return "", err
	}
	defer clear(plain)
	return s.SealAtRest(purpose, plain)
}

// eachTOTP calls fn for every stored TOTP record, in MaxSweepBatch pages.
func eachTOTP(ctx context.Context, st Store, fn func(rec *access.TOTP) error) error {
	var after int64
	for {
		page, err := st.ListTOTP(ctx, after, MaxSweepBatch)
		if err != nil {
			return fmt.Errorf("account: the TOTP records: %w", err)
		}
		for i := range page {
			if err := fn(&page[i]); err != nil {
				return fmt.Errorf("account: the TOTP record of user %d: %w", page[i].UserID, err)
			}
		}
		if len(page) < MaxSweepBatch {
			return nil
		}
		after = page[len(page)-1].UserID
	}
}
