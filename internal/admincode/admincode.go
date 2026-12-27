// Package admincode is the admin code's format: 112 random bits, the
// minimum NIST SP 800-63B-4 §3.1.2 sets for a look-up secret kept as an
// unsalted approved hash, and their CRC-8, as 24 Crockford base32 symbols
// shown in six groups of four.
package admincode

import (
	"crypto/rand"
	"crypto/sha256"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/crockford"
)

const (
	randomLen = 14            // 112 bits
	codeLen   = randomLen + 1 // then their check byte
)

// digestLabel prefixes the code in its digest, so no other value's
// SHA-256 is a code's.
const digestLabel = "admin-code;"

// Digest is a code's only kept form: SHA-256 over digestLabel and the
// code's 15 bytes.
type Digest [sha256.Size]byte

// New draws a code from crypto/rand and answers it shown and its digest.
func New() (shown access.Secret, d Digest) {
	var random [randomLen]byte
	_, _ = rand.Read(random[:]) // crypto/rand.Read never fails (Go 1.24+); it crashes the program instead
	return from(random)
}

// from is the code of random: the bytes, then their checksum, encoded
// most significant bit first, so its 120 bits fill 24 symbols exactly.
func from(random [randomLen]byte) (shown access.Secret, d Digest) {
	var b [codeLen]byte
	copy(b[:], random[:])
	b[randomLen] = checksum(random[:])
	return access.NewSecret(crockford.GroupFours(crockford.Encode(b[:]))), digest(b[:])
}

// Parse reads typed as a code and answers its digest. Its canonical input
// is crockford.Normalize's: separators dropped, ASCII case folded and
// Crockford's spellings of 0 and 1 read as those. It is a code when that
// is 24 symbols decoding to 15 bytes whose last is the checksum of the 14
// before it.
func Parse(typed string) (Digest, bool) {
	b, ok := crockford.Decode(crockford.Normalize(typed))
	if !ok || len(b) != codeLen || checksum(b[:randomLen]) != b[randomLen] {
		return Digest{}, false
	}
	return digest(b), true
}

func digest(code []byte) Digest {
	return sha256.Sum256(append([]byte(digestLabel), code...))
}

// checksum is b's CRC-8/SMBUS, the catalogue's CRC-8 (Greg Cook, "Catalogue
// of parametrised CRC algorithms"): width 8, poly 0x07, init 0x00, refin
// and refout false, xorout 0x00, check 0xF4, residue 0x00. It detects any
// one changed canonical symbol, an error of at most five adjacent bits;
// Crockford's other spellings of a symbol are no change.
func checksum(b []byte) byte {
	var c byte
	for _, x := range b {
		c ^= x
		for range 8 {
			if c&0x80 != 0 {
				c = c<<1 ^ 0x07
			} else {
				c <<= 1
			}
		}
	}
	return c
}
