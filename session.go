package access

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
)

// generateRandomHex returns n cryptographically random bytes, hex-encoded.
//
// It cannot fail, and so returns no error: since Go 1.24 [crypto/rand.Read] is
// documented never to return an error — it fills its argument entirely and
// crashes the program irrecoverably rather than reporting a failure a caller
// could mishandle. An always-nil error here would propagate to every token
// constructor below and invite the one fallback that must never exist in an
// auth library: degrading to a weaker source when "randomness failed".
func generateRandomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b) // never returns an error (Go 1.24+); it crashes instead
	return hex.EncodeToString(b)
}

// GenerateSessionToken generates a cryptographically random session token
// (256 bits / 32 bytes). It returns the hex-encoded plaintext token, to
// Reveal only into the cookie, and its [SessionHash], to store. It cannot
// fail; see [generateRandomHex].
func GenerateSessionToken() (plaintext Secret, hash Hash) {
	tok := generateRandomHex(32)
	return NewSecret(tok), SessionHash(tok)
}

// HexSHA256 returns the hex-encoded SHA-256 hash of s.
func HexSHA256(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// SessionHash returns the hex-encoded SHA-256 hash of a plaintext token.
func SessionHash(token string) Hash {
	return NewHash(HexSHA256(token))
}
