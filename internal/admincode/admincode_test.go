package admincode

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/cryptotest"

	"github.com/cplieger/access/internal/crockford"
)

// vectorFile is the code's vectors, which accesshttp's route tests read too.
var vectorFile = filepath.Join("..", "..", "web", "testdata", "admin-code", "vectors.json")

type vectors struct {
	Codes []struct {
		Random string `json:"random"`
		Check  string `json:"check"`
		Shown  string `json:"shown"`
		Digest string `json:"digest"`
	} `json:"codes"`
	Typed []struct {
		Typed string `json:"typed"`
		Shown string `json:"shown"`
	} `json:"typed"`
	Refused []string `json:"refused"`
}

func readVectors(t testing.TB) vectors {
	t.Helper()
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Codes) == 0 || len(v.Typed) == 0 || len(v.Refused) == 0 {
		t.Fatalf("%s holds %d codes, %d typed and %d refused values, want some of each", vectorFile, len(v.Codes), len(v.Typed), len(v.Refused))
	}
	return v
}

// TestChecksumCatalogue checks checksum against the CRC catalogue's
// CRC-8/SMBUS entry (https://reveng.sourceforge.io/crc-catalogue/1-15.htm,
// read 2026-12-19): its check value over "123456789", its residue, and the
// codeword it cites from FFmpeg 6.0, the bytes i+i*i for i below 1999 then
// 0xE3.
func TestChecksumCatalogue(t *testing.T) {
	t.Parallel()
	check := []byte("123456789")
	if got := checksum(check); got != 0xF4 {
		t.Errorf("checksum(%q) = %#02x, want the catalogue's check 0xf4", check, got)
	}
	if got := checksum(append(check, 0xF4)); got != 0x00 {
		t.Errorf("checksum of the check codeword = %#02x, want the catalogue's residue 0x00", got)
	}
	ffmpeg := make([]byte, 1999)
	for i := range ffmpeg {
		ffmpeg[i] = byte(i + i*i)
	}
	if got := checksum(ffmpeg); got != 0xE3 {
		t.Errorf("checksum of FFmpeg's codeword = %#02x, want 0xe3", got)
	}
}

// TestVectors checks the issuer and Parse against vectorFile, whose values
// were computed outside this package.
func TestVectors(t *testing.T) {
	t.Parallel()
	v := readVectors(t)
	for _, c := range v.Codes {
		var random [randomLen]byte
		if n, err := hex.Decode(random[:], []byte(c.Random)); err != nil || n != randomLen || len(c.Random) != 2*randomLen {
			t.Fatalf("random %q is not %d hex bytes", c.Random, randomLen)
		}
		shown, d := from(random)
		if got := hex.EncodeToString([]byte{checksum(random[:])}); got != c.Check {
			t.Errorf("%s: check %s, want %s", c.Random, got, c.Check)
		}
		if shown.Reveal() != c.Shown || hex.EncodeToString(d[:]) != c.Digest {
			t.Errorf("%s: shown %q digest %x, want %q and %s", c.Random, shown.Reveal(), d, c.Shown, c.Digest)
		}
		if got, ok := Parse(c.Shown); !ok || got != d {
			t.Errorf("Parse(%q) = %x, %t; want its digest", c.Shown, got, ok)
		}
	}
	digests := map[string]string{}
	for _, c := range v.Codes {
		digests[c.Shown] = c.Digest
	}
	for _, typed := range v.Typed {
		want, listed := digests[typed.Shown]
		if !listed {
			t.Fatalf("typed %q reads as %q, which is no listed code", typed.Typed, typed.Shown)
		}
		if got, ok := Parse(typed.Typed); !ok || hex.EncodeToString(got[:]) != want {
			t.Errorf("Parse(%q) = %x, %t; want %s, the digest of %q", typed.Typed, got, ok, want, typed.Shown)
		}
	}
	for _, s := range v.Refused {
		if _, ok := Parse(s); ok {
			t.Errorf("Parse(%q) accepted a value that is no code", s)
		}
	}
}

func TestEveryOneSymbolTypoRefused(t *testing.T) {
	t.Parallel()
	const symbols = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	for _, c := range readVectors(t).Codes {
		canonical := []byte(crockford.Normalize(c.Shown))
		for i := range canonical {
			for j := range len(symbols) {
				if symbols[j] == canonical[i] {
					continue
				}
				typo := append([]byte(nil), canonical...)
				typo[i] = symbols[j]
				if _, ok := Parse(string(typo)); ok {
					t.Errorf("Parse(%s) accepted %s with symbol %d replaced", typo, c.Shown, i)
				}
			}
		}
	}
}

// TestNewDraws sets the process's random source, so it runs serially.
func TestNewDraws(t *testing.T) {
	form := regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){5}$`)
	for seed := range uint64(8) {
		cryptotest.SetGlobalRandom(t, seed)
		shown, d := New()
		cryptotest.SetGlobalRandom(t, seed)
		var drawn [14]byte
		_, _ = rand.Read(drawn[:])
		if !form.MatchString(shown.Reveal()) {
			t.Errorf("seed %d: New shown %q, want six groups of four symbols", seed, shown.Reveal())
		}
		b, err := reference.DecodeString(strings.ReplaceAll(shown.Reveal(), "-", ""))
		if err != nil || len(b) != 15 || !bytes.Equal(b[:14], drawn[:]) || b[14] != checksum(drawn[:]) {
			t.Errorf("seed %d: New shown %q reads as %x, %v; want the stream's first 14 bytes %x and their check", seed, shown.Reveal(), b, err, drawn)
		}
		if d != sha256.Sum256(append([]byte("admin-code;"), b...)) {
			t.Errorf("seed %d: New digest %x, want SHA-256 over \"admin-code;\" and %x", seed, d, b)
		}
	}
}

// reference is Go's base32 decoder over Crockford's symbols, a second reader
// of a canonical code's 120 bits, most significant first.
var reference = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

func FuzzParse(f *testing.F) {
	v := readVectors(f)
	for _, c := range v.Codes {
		f.Add(c.Shown)
	}
	for _, typed := range v.Typed {
		f.Add(typed.Typed)
	}
	for _, s := range v.Refused {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, ok := Parse(s)
		canonical := crockford.Normalize(s)
		b, err := reference.DecodeString(canonical)
		code := len(canonical) == 24 && err == nil && len(b) == codeLen && checksum(b[:randomLen]) == b[randomLen]
		if ok != code {
			t.Fatalf("Parse(%q) accepted %t, want %t", s, ok, code)
		}
		if ok && d != sha256.Sum256(append([]byte("admin-code;"), b...)) {
			t.Fatalf("Parse(%q) = %x, want SHA-256 over \"admin-code;\" and %x", s, d, b)
		}
	})
}
