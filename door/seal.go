package door

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/bolttable/v2/settings"
	"github.com/cplieger/go/core/sealed"
)

// What a Door seals, each for its own purpose. The secrets of authenticator
// apps and of the login service are stored; the others are tickets and a
// cookie that come back, and hold their own end.
func secretPurpose(id int64) sealed.Purpose {
	return sealed.Purpose(fmt.Sprint("door/authenticator/", id))
}

// enrolPurpose names the person as they are: whatever changes about them
// ends an enrolment that is on its way.
func enrolPurpose(id int64, p *person) sealed.Purpose {
	return sealed.Purpose(fmt.Sprint("door/enrol/", id, "/", p.Revision))
}

const (
	passkeyPurpose sealed.Purpose = "door/passkey"
	browserPurpose sealed.Purpose = "door/browser"
	servicePurpose sealed.Purpose = "door/login-service"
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

// reseal opens every stored secret with both and seals it with fresh. One that opens with neither stays as it is: a second factor
// stays demanded, and its person needs a one-time code.
func reseal(tx *bolttable.Tx, both, fresh *sealed.Sealer) error {
	again := func(p sealed.Purpose, value string) (string, error) {
		b, err := both.Open(p, value)
		if errors.Is(err, sealed.ErrInvalid) {
			return value, nil
		}
		if err != nil {
			return "", err
		}
		return fresh.Seal(p, b)
	}
	all := map[int64]*person{}
	if err := people.Scan(tx.Read(), bolttable.Range{}, func(id int64, p *person) (bool, error) {
		if p.Authenticator != "" {
			all[id] = p
		}
		return true, nil
	}); err != nil {
		return err
	}
	for id, p := range all {
		var err error
		if p.Authenticator, err = again(secretPurpose(id), p.Authenticator); err != nil {
			return err
		}
		if err := people.Put(tx, id, p); err != nil {
			return err
		}
	}
	return signInRules.Rewrite(tx, func(v *SignInRules) error {
		text := v.Service.Secret.Text()
		if text == "" {
			return nil
		}
		text, err := again(servicePurpose, text)
		v.Service.Secret = settings.NewSecret(text)
		return err
	})
}

// ChangeKey seals every stored secret of the accounts file at path anew,
// while the app is stopped: the accounts' part of sealed.KeyFile.Change.
// Known browsers are forgotten with the old key.
func ChangeKey(ctx context.Context, path string, both, fresh *sealed.Sealer, log *slog.Logger) (err error) {
	db, err := bolttable.Open(ctx, path, schema, storeOptions(log))
	if err != nil {
		return err
	}
	defer func() {
		ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer stop()
		err = errors.Join(err, db.Close(ctx))
	}()
	return db.Update(ctx, func(tx *bolttable.Tx) error { return reseal(tx, both, fresh) })
}
