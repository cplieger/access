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
	// grantedLifetime is a granted cookie's seal (GrantedCookie).
	grantedLifetime = time.Hour
	deviceIDLen     = 16
	// devicePayloadLen is the sealed payload: the user ID, the device ID,
	// the device generation it was sealed under (8 bytes) and the granted
	// flag (1 byte): 1 for GrantedCookie's cookie, 0 for DeviceCookie's;
	// open refuses another value.
	devicePayloadLen = 8 + deviceIDLen + 8 + 1
)

type deviceID [deviceIDLen]byte

// sealedDevice is what a device cookie seals.
type sealedDevice struct {
	userID     int64
	generation uint64
	id         deviceID
	granted    bool
}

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
// completed sign-in. It seals generation, the user's stored
// access.User.DeviceGeneration, and keeps the device ID of a presented
// cookie that is valid for acct under it, a granted one included, so a
// device stays one device and a granted cookie's first completed sign-in
// replaces it with a normal one. It returns the zero Secret for any other
// Account.
func (l *Limiter) DeviceCookie(acct Account, generation uint64, presented access.Secret) access.Secret {
	if !acct.user {
		return access.Secret{}
	}
	now := l.now()
	d, ok := l.openDevice(acct, generation, presented, now)
	if !ok {
		d = sealedDevice{userID: acct.id, generation: generation, id: newDeviceID()}
	}
	d.granted = false
	return l.sealDevice(d, now)
}

// GrantedCookie returns the cookie an admin code's redemption leaves for
// acct, a UserKey, under generation, and the Binding that trusts that cookie
// alone: the zero Secret, keeping presented, when presented is
// DeviceCookie's cookie valid for acct under generation; else a granted
// cookie, sealed for an hour, whose device bucket holds grantedRate's
// failures, keeping a valid granted cookie's device ID. For any other
// Account it is the zero Secret and an untrusted Binding.
func (l *Limiter) GrantedCookie(acct Account, generation uint64, presented access.Secret) (access.Secret, Binding) {
	if !acct.user {
		return access.Secret{}, untrusting(acct, generation)
	}
	now := l.now()
	d, ok := l.openDevice(acct, generation, presented, now)
	if ok && !d.granted {
		return access.Secret{}, trusting(acct, generation, d)
	}
	if !ok {
		d = sealedDevice{userID: acct.id, generation: generation, id: newDeviceID()}
	}
	d.granted = true
	return l.sealDevice(d, now), trusting(acct, generation, d)
}

// Trusted reports whether presented is a device cookie Attempt counts in
// acct's device bucket under generation, the user's stored device
// generation: the trust context of acct's attempts from it.
func (l *Limiter) Trusted(acct Account, generation uint64, presented access.Secret) bool {
	_, ok := l.openDevice(acct, generation, presented, l.now())
	return ok
}

// Binding is the device trust an admitted Reservation fixed for the rest of
// its sign-in, holding no secret. The zero Binding is no earlier step: a
// first step or a step-up. A bound one is untrusted, or trusted for any
// cookie that opens to the user, device, device generation and kind
// (granted or normal) its step's cookie sealed, a fresh seal included.
type Binding struct {
	generation uint64
	userID     int64
	device     deviceID
	state      bindState
	granted    bool
	user       bool // an attempt on a user: generation is the one it was admitted under
}

type bindState uint8

const (
	unbound bindState = iota
	boundUntrusted
	boundTrusted
)

// trusting is the Binding that trusts d, a cookie of acct's user under
// generation, and no other cookie.
func trusting(acct Account, generation uint64, d sealedDevice) Binding {
	return Binding{state: boundTrusted, userID: acct.id, device: d.id, generation: generation, granted: d.granted, user: true}
}

// untrusting is the Binding of an attempt on acct, admitted under
// generation, that trusts no device: for a UserKey it keeps that
// generation, which Holds compares.
func untrusting(acct Account, generation uint64) Binding {
	if !acct.user {
		return Binding{state: boundUntrusted}
	}
	return Binding{state: boundUntrusted, userID: acct.id, generation: generation, user: true}
}

// Trusted reports whether b is trusted for a device.
func (b Binding) Trusted() bool { return b.state == boundTrusted }

// Holds reports whether b still stands for a user whose stored device
// generation is generation: for an attempt on a user, trusted or not, only
// under the generation it was admitted under, so a raise between an
// attempt's admission and its write ends the attempt; always for the zero
// Binding and an attempt on no user's key.
func (b Binding) Holds(generation uint64) bool {
	return !b.user || b.generation == generation
}

// admits reports whether b lets an attempt on acct under generation trust
// d, the device its cookie opened to: any device for the zero Binding,
// none for an untrusted one, and only b's user, device, generation and
// cookie kind for a trusted one.
func (b Binding) admits(acct Account, generation uint64, d sealedDevice) bool {
	switch b.state {
	case unbound:
		return true
	case boundTrusted:
		return acct.id == b.userID && d.id == b.device && generation == b.generation && d.granted == b.granted
	}
	return false
}

// openDevice returns what presented seals when acct is a UserKey and
// presented is a device cookie sealed for acct's user under generation and
// unexpired at now.
func (l *Limiter) openDevice(acct Account, generation uint64, presented access.Secret, now time.Time) (sealedDevice, bool) {
	if !acct.user {
		return sealedDevice{}, false
	}
	d, ok := l.openCookie(presented, now)
	if !ok || d.userID != acct.id || d.generation != generation {
		return sealedDevice{}, false
	}
	return d, true
}

// openCookie returns what presented seals when it is a device cookie of
// this format, unexpired at now.
func (l *Limiter) openCookie(presented access.Secret, now time.Time) (sealedDevice, bool) {
	if presented.IsZero() {
		return sealedDevice{}, false
	}
	payload, err := l.devices.Open(devicePurpose, presented.Reveal(), now)
	if err != nil || len(payload) != devicePayloadLen || payload[devicePayloadLen-1] > 1 {
		return sealedDevice{}, false
	}
	return sealedDevice{
		userID:     int64(binary.BigEndian.Uint64(payload)), //nolint:gosec // G115: the ID's bits, as sealed
		generation: binary.BigEndian.Uint64(payload[8+deviceIDLen:]),
		id:         deviceID(payload[8 : 8+deviceIDLen]),
		granted:    payload[devicePayloadLen-1] == 1,
	}, true
}

// sealDevice seals d, for grantedLifetime when it is granted and
// deviceLifetime otherwise; DeviceCookie and GrantedCookie are its only
// callers.
func (l *Limiter) sealDevice(d sealedDevice, now time.Time) access.Secret {
	payload := binary.BigEndian.AppendUint64(make([]byte, 0, devicePayloadLen), uint64(d.userID)) //nolint:gosec // G115: the ID's bits, not its value
	payload = binary.BigEndian.AppendUint64(append(payload, d.id[:]...), d.generation)
	lifetime := deviceLifetime
	if d.granted {
		payload, lifetime = append(payload, 1), grantedLifetime
	} else {
		payload = append(payload, 0)
	}
	sealed, err := l.devices.Seal(devicePurpose, payload, now.Add(lifetime))
	if err != nil {
		// Seal refuses only a payload over access.MaxSealPayload, and this
		// one is always devicePayloadLen bytes.
		panic(fmt.Sprintf("ratelimit: sealing the fixed %d-byte device payload: %v", devicePayloadLen, err))
	}
	return access.NewSecret(sealed)
}
