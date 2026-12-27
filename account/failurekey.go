package account

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/cplieger/go/masked"
	"github.com/cplieger/go/sealed/v2"
)

// failureKeyPurpose is the at-rest purpose of the stored failure key.
const failureKeyPurpose sealed.Purpose = "access/failure-key"

// failureKeySize is the failure key's length: RFC 2104 section 3 asks for at
// least the hash's output length, 32 bytes for SHA-256.
const failureKeySize = 32

// loadFailureKey reads the stored failure key in one Update, drawing and
// storing one when none is stored, or when the stored one opens under no
// key the Sealer holds or is not failureKeySize bytes: the new key orphans
// every failure record, which the next sweep prunes, so it logs one ERROR.
func (s *Service) loadFailureKey(ctx context.Context) error {
	var key []byte
	var reset string
	err := s.update(ctx, func(tx Tx) error {
		reset = ""
		stored, found, err := tx.FailureKey(ctx)
		if err != nil {
			return err
		}
		if found {
			k, _, openErr := s.sealer.OpenAtRest(failureKeyPurpose, stored)
			switch {
			case openErr == nil && len(k) == failureKeySize:
				key = k
				return nil
			case openErr == nil:
				reset = fmt.Sprintf("the stored failure key is %d bytes, not %d", len(k), failureKeySize)
			case errors.Is(openErr, sealed.ErrInvalid):
				reset = "the stored failure key opens under no key of Config.Sealer"
			default:
				return openErr
			}
		}
		key = make([]byte, failureKeySize)
		_, _ = rand.Read(key) // crypto/rand.Read never fails (Go 1.24+)
		v, err := s.sealer.SealAtRest(failureKeyPurpose, key)
		if err != nil {
			return err
		}
		return tx.SetFailureKey(ctx, v)
	})
	if err != nil {
		return fmt.Errorf("account: the stored failure key: %w", err)
	}
	if reset != "" {
		s.logger().Error("account: failure counts and locks reset: " + reset)
	}
	s.failureKey = masked.NewSecret(string(key))
	clear(key)
	return nil
}
