package ratelimit

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/cplieger/access"
)

const (
	devicePurpose  = "ratelimit-device"
	deviceLifetime = 180 * 24 * time.Hour
	deviceIDLen    = 16
	// devicePayloadLen is the sealed payload: the user ID, the device ID,
	// then the device generation (8 bytes) and the granted flag (1 byte),
	// which every cookie seals 0 and open refuses otherwise.
	devicePayloadLen = 8 + deviceIDLen + 8 + 1
)

// deviceZeroTail is the payload's generation and granted flag.
var deviceZeroTail [devicePayloadLen - 8 - deviceIDLen]byte

type deviceID [deviceIDLen]byte

// deviceKey is the device dimension's key: one device of one account.
type deviceKey struct {
	acct Account
	id   deviceID
}

func newDeviceID() deviceID {
	var id deviceID
	rand.Read(id[:]) // never returns an error (Go 1.24+); it crashes instead
	return id
}

// DeviceCookie returns a fresh device cookie for acct, a UserKey, after a
// completed sign-in, and is the only place one is sealed. It keeps the
// device ID of a presented cookie that is valid for acct, so a device stays
// one device. It returns the zero Secret for any other Account.
func (l *Limiter) DeviceCookie(acct Account, presented access.Secret) access.Secret {
	if !acct.user {
		return access.Secret{}
	}
	now := l.now()
	id, ok := l.openDevice(acct, presented, now)
	if !ok {
		id = newDeviceID()
	}
	return l.sealDevice(acct, id, now)
}

// Trusted reports whether presented is a device cookie Attempt counts in
// acct's device bucket: the trust context of acct's attempts from it.
func (l *Limiter) Trusted(acct Account, presented access.Secret) bool {
	_, ok := l.openDevice(acct, presented, l.now())
	return ok
}

// SameDevice reports whether trusted and presented are both device cookies
// Trusted reports for acct and seal the same device, so a cookie DeviceCookie
// sealed again for that device matches the one it replaced.
func (l *Limiter) SameDevice(acct Account, trusted, presented access.Secret) bool {
	now := l.now()
	want, ok := l.openDevice(acct, trusted, now)
	if !ok {
		return false
	}
	got, ok := l.openDevice(acct, presented, now)
	return ok && got == want
}

// openDevice returns the device ID of presented when acct is a UserKey and
// presented is a device cookie sealed for acct's user and unexpired at now.
func (l *Limiter) openDevice(acct Account, presented access.Secret, now time.Time) (id deviceID, ok bool) {
	if !acct.user {
		return deviceID{}, false
	}
	userID, id, ok := l.openCookie(presented, now)
	if !ok || userID != acct.id {
		return deviceID{}, false
	}
	return id, true
}

// openCookie returns the user ID and device ID presented seals when it is a
// device cookie of this format, unexpired at now.
func (l *Limiter) openCookie(presented access.Secret, now time.Time) (userID int64, id deviceID, ok bool) {
	if presented.IsZero() {
		return 0, deviceID{}, false
	}
	payload, err := l.devices.Open(devicePurpose, presented.Reveal(), now)
	if err != nil || len(payload) != devicePayloadLen || !bytes.Equal(payload[8+deviceIDLen:], deviceZeroTail[:]) {
		return 0, deviceID{}, false
	}
	return int64(binary.BigEndian.Uint64(payload)), deviceID(payload[8 : 8+deviceIDLen]), true //nolint:gosec // G115: the ID's bits, as sealed
}

func (l *Limiter) sealDevice(acct Account, id deviceID, now time.Time) access.Secret {
	payload := binary.BigEndian.AppendUint64(make([]byte, 0, devicePayloadLen), uint64(acct.id)) //nolint:gosec // G115: the ID's bits, not its value
	payload = append(append(payload, id[:]...), deviceZeroTail[:]...)
	sealed, err := l.devices.Seal(devicePurpose, payload, now.Add(deviceLifetime))
	if err != nil {
		// Seal refuses only a payload over access.MaxSealPayload, and this
		// one is always devicePayloadLen bytes.
		panic(fmt.Sprintf("ratelimit: sealing the fixed %d-byte device payload: %v", devicePayloadLen, err))
	}
	return access.NewSecret(sealed)
}
