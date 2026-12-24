package door

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/cplieger/go/core/sealed"
)

// What a Door seals, each for its own purpose. The secret of an
// authenticator app is the only one that is stored; the others are tickets
// and a cookie that come back, and hold their own end.
func secretPurpose(id int64) sealed.Purpose {
	return sealed.Purpose(fmt.Sprint("door/authenticator/", id))
}

func enrolPurpose(id int64) sealed.Purpose { return sealed.Purpose(fmt.Sprint("door/enrol/", id)) }

const (
	passkeyPurpose sealed.Purpose = "door/passkey"
	browserPurpose sealed.Purpose = "door/browser"
)

// errEnded is a ticket that was ours and is over.
var errEnded = errors.New("door: the ticket has ended")

func (d *Door) sealUntil(p sealed.Purpose, payload []byte, end time.Time) (string, error) {
	return sealUntil(d.sealer, p, payload, end)
}

func (d *Door) openUntil(p sealed.Purpose, value string, now time.Time) ([]byte, error) {
	return openUntil(d.sealer, p, value, now)
}

func sealUntil(s *sealed.Sealer, p sealed.Purpose, payload []byte, end time.Time) (string, error) {
	return s.Seal(p, append(binary.BigEndian.AppendUint64(nil, uint64(end.UnixNano())), payload...)) //nolint:gosec // after 1970
}

func openUntil(s *sealed.Sealer, p sealed.Purpose, value string, now time.Time) ([]byte, error) {
	b, err := s.Open(p, value)
	if err != nil {
		return nil, err
	}
	if len(b) < 8 {
		return nil, sealed.ErrInvalid
	}
	if !now.Before(time.Unix(0, int64(binary.BigEndian.Uint64(b)))) { //nolint:gosec // written above
		return nil, errEnded
	}
	return b[8:], nil
}
