// Package onetime makes and recognises one-time codes: what somebody types
// into the password field to join an app or to come back in. A code is
// 80 random bits and a check, 20 symbols shown as XXXX-XXXX-XXXX-XXXX-XXXX.
package onetime

import (
	"crypto/rand"
	"crypto/sha256"
	"hash/crc32"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/crockford"
)

const (
	randomBytes   = 10 // 80 bits, 16 symbols
	randomSymbols = 16
	checkSymbols  = 4
	symbols       = randomSymbols + checkSymbols
	alphabet      = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

// Digest is what is stored for a code. A fast hash is enough for a random
// secret of this length.
type Digest [sha256.Size]byte

// New draws a code: the form to show once, and its digest to store.
func New() (shown access.Secret, stored Digest) {
	var r [randomBytes]byte
	_, _ = rand.Read(r[:]) // never fails (Go 1.24+): the program ends instead
	code := withCheck(crockford.Encode(r[:]))
	var b strings.Builder
	for i := 0; i < symbols; i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(code[i : i+4])
	}
	return access.NewSecret(b.String()), digest(code)
}

// Recognise reports whether typed has the form of a code, and its digest if
// so. Case, spaces and hyphens do not matter, nor O for 0, and I or L for 1.
// The check is public and protects nothing: it tells a code from a password
// before anything is looked up. A password may have the form by chance, so a
// caller that finds no such digest goes on with it as a password.
func Recognise(typed string) (Digest, bool) {
	if len(typed) > 4*symbols {
		return Digest{}, false
	}
	code := crockford.Normalize(typed)
	if len(code) != symbols || strings.Trim(code, alphabet) != "" || withCheck(code[:randomSymbols]) != code {
		return Digest{}, false
	}
	return digest(code), true
}

// withCheck is random followed by the low 20 bits of its CRC-32 (IEEE), four
// symbols, highest first. The page computes the same.
func withCheck(random string) string {
	sum := crc32.ChecksumIEEE([]byte(random))
	b := []byte(random)
	for i := checkSymbols - 1; i >= 0; i-- {
		b = append(b, alphabet[sum>>(5*i)&31])
	}
	return string(b)
}

func digest(code string) Digest { return sha256.Sum256([]byte("access one-time code\x00" + code)) }
