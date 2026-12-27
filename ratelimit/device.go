package ratelimit

import (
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
	// the caller's generation (8 bytes), then the granted flag (1 byte),
	// which every cookie seals 0 and open refuses otherwise.
	devicePayloadLen = 8 + deviceIDLen + 8 + 1
)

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
// one device. It returns the zero Secret for any other Account. The cookie
// seals generation, a counter of the caller's that Binding.Generation
// answers, so a caller can tell a cookie from before an event; the limiter
// itself does not read it.
func (l *Limiter) DeviceCookie(acct Account, generation uint64, presented access.Secret) access.Secret {
	if !acct.user {
		return access.Secret{}
	}
	now := l.now()
	id, _, ok := l.openDevice(acct, presented, now)
	if !ok {
		id = newDeviceID()
	}
	return l.sealDevice(acct, id, generation, now)
}

// Trusted reports whether presented is a device cookie Attempt counts in
// acct's device bucket: the trust context of acct's attempts from it.
func (l *Limiter) Trusted(acct Account, presented access.Secret) bool {
	_, _, ok := l.openDevice(acct, presented, l.now())
	return ok
}

// Binding is the device trust an admitted Reservation fixed for the rest of
// its sign-in, holding no secret. The zero Binding is no earlier step: a
// first step or a step-up. A bound one is untrusted, or trusted for the
// user and device its step's cookie sealed.
type Binding struct {
	state      bindState
	userID     int64
	generation uint64
	device     deviceID
}

type bindState uint8

const (
	unbound bindState = iota
	boundUntrusted
	boundTrusted
)

// Trusted reports whether b is trusted for a device.
func (b Binding) Trusted() bool { return b.state == boundTrusted }

// Generation is the generation a trusted b's cookie sealed (DeviceCookie),
// 0 for any other.
func (b Binding) Generation() uint64 { return b.generation }

// admits reports whether b lets an attempt on acct trust the device id its
// cookie opened to: any device for the zero Binding, none for an untrusted
// one, and only b's user and device for a trusted one.
func (b Binding) admits(acct Account, id deviceID) bool {
	switch b.state {
	case unbound:
		return true
	case boundTrusted:
		return acct.id == b.userID && id == b.device
	}
	return false
}

// openDevice returns the device ID and the generation of presented when acct is a UserKey and
// presented is a device cookie sealed for acct's user and unexpired at now.
func (l *Limiter) openDevice(acct Account, presented access.Secret, now time.Time) (id deviceID, generation uint64, ok bool) {
	if !acct.user {
		return deviceID{}, 0, false
	}
	userID, id, generation, ok := l.openCookie(presented, now)
	if !ok || userID != acct.id {
		return deviceID{}, 0, false
	}
	return id, generation, true
}

// openCookie returns the user ID, device ID and generation presented seals when it is a
// device cookie of this format, unexpired at now.
func (l *Limiter) openCookie(presented access.Secret, now time.Time) (userID int64, id deviceID, generation uint64, ok bool) {
	if presented.IsZero() {
		return 0, deviceID{}, 0, false
	}
	payload, err := l.devices.Open(devicePurpose, presented.Reveal(), now)
	if err != nil || len(payload) != devicePayloadLen || payload[devicePayloadLen-1] != 0 {
		return 0, deviceID{}, 0, false
	}
	return int64(binary.BigEndian.Uint64(payload)), deviceID(payload[8 : 8+deviceIDLen]), binary.BigEndian.Uint64(payload[8+deviceIDLen:]), true //nolint:gosec // G115: the ID's bits, as sealed
}

func (l *Limiter) sealDevice(acct Account, id deviceID, generation uint64, now time.Time) access.Secret {
	payload := binary.BigEndian.AppendUint64(make([]byte, 0, devicePayloadLen), uint64(acct.id)) //nolint:gosec // G115: the ID's bits, not its value
	payload = append(binary.BigEndian.AppendUint64(append(payload, id[:]...), generation), 0)
	sealed, err := l.devices.Seal(devicePurpose, payload, now.Add(deviceLifetime))
	if err != nil {
		// Seal refuses only a payload over access.MaxSealPayload, and this
		// one is always devicePayloadLen bytes.
		panic(fmt.Sprintf("ratelimit: sealing the fixed %d-byte device payload: %v", devicePayloadLen, err))
	}
	return access.NewSecret(sealed)
}
