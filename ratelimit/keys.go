package ratelimit

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"

	"github.com/cplieger/access"
)

// maxRawAccountKey caps the raw bytes of a refused username that its key's
// digest covers, and nothing more: NameKey still passes the whole input to
// access.NormalizeUsername first.
const maxRawAccountKey = 256

// IP is the IP dimension's key. Build it with IPKey; the zero value is the
// shared "unknown" key, the one IPKey returns for the zero netip.Addr.
type IP struct{ addr netip.Addr }

// IPKey returns addr's key. A 4in6 address keys as its IPv4 form, IPv4
// keeps all 32 bits, an IPv6 zone is dropped, and IPv6 is masked to
// Config.IPv6Prefix when the Limiter admits it. The zero Addr maps to one
// shared "unknown" key, whose use the Limiter WARNs about at most once a
// minute.
func IPKey(addr netip.Addr) IP {
	return IP{addr: addr.Unmap().WithZone("")}
}

// bucket returns ip's admission key under an IPv6 prefix of bits.
func (ip IP) bucket(bits int) netip.Addr {
	if !ip.addr.Is6() {
		return ip.addr // IPv4 /32, or the zero "unknown" key
	}
	p, _ := ip.addr.Prefix(bits) // New refuses a bits outside [48, 128], Prefix's only error
	return p.Addr()
}

// Account is the account dimension's key. Build it with UserKey, StepKey, NameKey
// or IdentityKey; the zero value means no account, an IP-only Attempt.
type Account struct {
	// digest is the SHA-256 of a flag byte naming the key's kind and the
	// key bytes, so every key has one size whatever the name's length, and
	// keys of two kinds never meet.
	digest [sha256.Size]byte
	// id is a UserKey's user ID, which its known browsers belong to.
	id int64
	// user marks UserKey's and StepKey's keys, the only ones with known browsers.
	user bool
	// step marks StepKey's.
	step bool
}

// UserKey returns the key of the user whose ID is id, for every attempt on
// a known user. A user's ID never changes and is never reused, so a rename
// keeps the user's failures and known browsers, and a new user given a
// freed name inherits neither.
func UserKey(id int64) Account {
	key := binary.BigEndian.AppendUint64([]byte{flagUser}, uint64(id)) //nolint:gosec // G115: the ID's bits, not its value
	return Account{digest: sha256.Sum256(key), id: id, user: true}
}

// StepKey returns the key of the second step of a sign-in of the user whose ID is id. Only
// who has passed the first step fails on it, so the wrong passwords of others on UserKey
// keep nobody from it. The user's known browsers are known on it too.
func StepKey(id int64) Account {
	key := binary.BigEndian.AppendUint64([]byte{flagStep}, uint64(id)) //nolint:gosec // G115: the ID's bits, not its value
	return Account{digest: sha256.Sum256(key), id: id, user: true, step: true}
}

// StepNameKey is StepKey for somebody who is no user yet, such as an invited person who
// sets up their second factor: of username's form in NameKey.
func StepNameKey(username string) Account {
	a := NameKey(username)
	return Account{digest: sha256.Sum256(append([]byte{flagStepName}, a.digest[:]...))}
}

// NameKey returns the key of username when no user holds it: its
// access.NormalizeUsername form, so every spelling of one name shares one
// key. A refused input keys as its raw bytes capped at 256, apart from
// every canonical name, so a refusal never escapes the account dimension.
// Every key has the same fixed size, however long the username. No
// browser is known on a NameKey.
func NameKey(username string) Account {
	if canonical, err := access.NormalizeUsername(username); err == nil {
		return accountOf(false, canonical)
	}
	return accountOf(true, username[:min(len(username), maxRawAccountKey)])
}

// IdentityKey returns id's key, for an attempt counted on an OIDC identity
// rather than on a user: the pair's, length-prefixed, apart from every
// other key.
func IdentityKey(id access.OIDCIdentity) Account {
	key := binary.AppendUvarint(nil, uint64(len(id.Issuer)))
	key = append(append(key, id.Issuer...), id.Subject...)
	return Account{digest: sha256.Sum256(append([]byte{flagIdentity}, key...))}
}

// The flag byte that opens an Account's digest input, so no two kinds of
// key collide.
const (
	flagCanonical byte = iota
	flagRaw
	flagIdentity
	flagUser
	flagStep
	flagStepName
)

func accountOf(raw bool, key string) Account {
	flag := flagCanonical
	if raw {
		flag = flagRaw
	}
	return Account{digest: sha256.Sum256(append([]byte{flag}, key...))}
}

func (a Account) isZero() bool { return a == Account{} }
