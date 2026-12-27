package access

import (
	"fmt"
	"log/slog"

	"github.com/cplieger/go/masked"
)

// Hash holds a stored credential hash: a PHC Argon2id string, or the hex
// SHA-256 of a session token, an API key or a one-time token, in a
// masked.Secret: every printing route (fmt, slog, JSON, a text encoder,
// reflection) renders "[redacted]", masked bytes or an address, "" when
// zero; only Reveal returns the text. == does not compile on a Hash: use
// Equal, and key a map on Key. A Hash is no masked.Secret. Hash has no
// decoder: a store writes Reveal() and reads with NewHash.
type Hash struct {
	_ [0]func()
	s masked.Secret
}

// NewHash wraps encoded. NewHash("") is the zero Hash.
func NewHash(encoded string) Hash { return Hash{s: masked.NewSecret(encoded)} }

// Reveal returns the text, or "" for the zero value.
func (h Hash) Reveal() string { return h.s.Reveal() }

// IsZero reports whether h holds no text.
func (h Hash) IsZero() bool { return h.s.IsZero() }

// Equal reports, in constant time for any two values, whether h and o hold
// the same text. Two zero values are equal, and a zero value equals no other.
func (h Hash) Equal(o Hash) bool { return h.s.Equal(o.s) }

// HashKey is a Hash's comparable form: equal texts give equal keys within
// the process, so it is a valid map key, and == on it is a fixed-size
// compare. It reveals nothing a reflective printer of the Hash does not
// already show. A non-zero key is valid only in the process that made it: a
// durable index keys on Reveal().
type HashKey [32]byte

// Key returns h's HashKey, its masked.Secret's per-process tag; the zero Hash
// gives the zero HashKey.
func (h Hash) Key() HashKey { return HashKey(h.s.Key()) }

// Format writes "[redacted]", or nothing for the zero value, for every verb
// fmt routes to it.
func (h Hash) Format(f fmt.State, verb rune) { h.s.Format(f, verb) }

// LogValue returns the redacted rendering as a string value.
func (h Hash) LogValue() slog.Value { return h.s.LogValue() }

// String returns the redacted rendering.
func (h Hash) String() string { return h.s.String() }

// MarshalText returns the redacted rendering, so a text encoder tells a set
// Hash from the zero one and writes neither's text.
func (h Hash) MarshalText() ([]byte, error) { return h.s.MarshalText() }

// AppendText appends the redacted rendering to b.
func (h Hash) AppendText(b []byte) ([]byte, error) { return h.s.AppendText(b) }

// MarshalJSON encodes the redacted rendering as a JSON string.
func (h Hash) MarshalJSON() ([]byte, error) { return h.s.MarshalJSON() }
