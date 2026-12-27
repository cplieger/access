package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/masked"
	"github.com/cplieger/go/sealed/v2"
)

// deviceLabel derives the device cookie's sealer from Config.Sealer, and is
// the purpose of every value on it: a rotation replaces the derived key, so
// it untrusts every device until its next sign-in.
const deviceLabel sealed.Label = "access/device"

const (
	// deviceLifetime is how long a device cookie stays valid after the
	// sign-in that issued it.
	deviceLifetime = 180 * 24 * time.Hour
	deviceIDLen    = len(ratelimit.Device{})
	deviceUserLen  = 8
	// devicePayloadLen is the sealed payload: the device ID, the account's
	// user ID and the SHA-256 of its canonical username (OWASP's device
	// cookie binds the login and a nonce). The ID ends the cookie's trust
	// once the account is deleted and its name given to another; the digest
	// once it is renamed.
	devicePayloadLen = deviceIDLen + deviceUserLen + sha256.Size
)

// deviceClaim is what an opened device cookie names.
type deviceClaim struct {
	digest [sha256.Size]byte
	user   int64
	id     ratelimit.Device
}

// names reports whether the claim names u as stored.
func (d *deviceClaim) names(u *access.User) bool {
	return d.user == u.ID && d.digest == sha256.Sum256([]byte(u.Username))
}

// devicePayload is the payload of a cookie naming device id for u.
func devicePayload(id ratelimit.Device, u *access.User) []byte {
	digest := sha256.Sum256([]byte(u.Username))
	return append(binary.BigEndian.AppendUint64(id[:], uint64(u.ID)), digest[:]...) //nolint:gosec // G115: a user ID is positive (rule 17)
}

// readDevice is the claim presented carries; false when it is absent, does
// not open, has expired or holds another payload. A Sealer holding no key is
// a backend error.
func (s *Service) readDevice(presented masked.Secret) (deviceClaim, bool, error) {
	if presented.IsZero() {
		return deviceClaim{}, false, nil
	}
	payload, _, err := s.devices.Open(sealed.Purpose(deviceLabel), presented.Reveal())
	switch {
	case errors.Is(err, sealed.ErrNoKey):
		return deviceClaim{}, false, backend(err)
	case err != nil || len(payload) != devicePayloadLen:
		return deviceClaim{}, false, nil
	}
	d := deviceClaim{id: ratelimit.Device(payload[:deviceIDLen]), user: int64(binary.BigEndian.Uint64(payload[deviceIDLen:])), digest: [sha256.Size]byte(payload[deviceIDLen+deviceUserLen:])} //nolint:gosec // G115: compared with a stored ID only
	return d, true, nil
}

// trustedDevice is the device presented names for the account stored under
// canonical, or the zero Device when presented names none, or names another
// account or one no longer stored. A Sealer holding no key and a store error
// are backend errors.
func (s *Service) trustedDevice(ctx context.Context, canonical string, presented masked.Secret) (ratelimit.Device, error) {
	d, ok, err := s.readDevice(presented)
	if err != nil || !ok {
		return ratelimit.Device{}, err
	}
	u, found, err := s.store.UserByUsername(ctx, canonical)
	switch {
	case err != nil:
		return ratelimit.Device{}, storeErr(err)
	case !found || !d.names(u):
		return ratelimit.Device{}, nil
	}
	return d.id, nil
}

// deviceCookie is the device cookie a completed sign-in or step-up of u from
// c answers: it keeps the device of a cookie c presents that is valid for u,
// so a device stays one device, and names a new random device otherwise. It
// runs after the session committed, so a Sealer holding no key answers the
// zero cookie, which sets none, and logs one ERROR rather than withhold the
// session's token.
func (s *Service) deviceCookie(u *access.User, c Client) masked.Secret { //nolint:gocritic // hugeParam: the request's Client
	d, ok, err := s.readDevice(c.Device)
	if err == nil {
		id := d.id
		if !ok || !d.names(u) {
			rand.Read(id[:]) // never returns an error (Go 1.24+); it crashes instead
		}
		var v string
		if v, err = s.devices.Seal(sealed.Purpose(deviceLabel), devicePayload(id, u), deviceLifetime); err == nil {
			return masked.NewSecret(v)
		}
	}
	s.logger().Error("account: no device cookie issued; the sign-in stands", "err", err)
	return masked.Secret{}
}

// attempt admits a on canonical's account, with the device c's cookie
// names for it.
func (s *Service) attempt(ctx context.Context, a ratelimit.Attempt, canonical string, c Client) (*ratelimit.Reservation, error) { //nolint:gocritic // hugeParam: the request's Client
	dev, err := s.trustedDevice(ctx, canonical, c.Device)
	if err != nil {
		return nil, err
	}
	a.Account, a.Device = ratelimit.AccountKey(canonical), dev
	return s.limiter.Attempt(a)
}
