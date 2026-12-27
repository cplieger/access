package account

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
)

// idDraws bounds the draws one create makes: a clash of two 53-bit draws is
// so rare that a third one in a row means the store answers ErrIDTaken for
// every ID, and the create fails as a store failure.
const idDraws = 3

// newID is a user or key ID drawn uniformly from [1, 2^53 − 1] (rule 17).
func newID() int64 {
	for {
		var b [8]byte
		_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error (Go 1.24)
		if id := int64(binary.BigEndian.Uint64(b[:]) & (1<<53 - 1)); id != 0 {
			return id
		}
	}
}

// withNewID sets a fresh ID through set and runs create, drawing again while
// the store answers ErrIDTaken, at most idDraws times.
func withNewID(set func(id int64), create func() error) error {
	var err error
	for range idDraws {
		set(newID())
		if err = create(); !errors.Is(err, ErrIDTaken) {
			return err
		}
	}
	return err
}
