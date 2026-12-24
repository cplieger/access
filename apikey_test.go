package access

import (
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/cplieger/access/internal/printcheck"
	"pgregory.net/rapid"
)

func TestProperty_APIKeyFormatAndUniqueness(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(2, 20).Draw(t, "n")
		plaintexts := make(map[string]struct{}, n)
		hashes := make(map[string]struct{}, n)

		for range n {
			k, err := GenerateAPIKey("ak_")
			if err != nil {
				t.Fatalf("GenerateAPIKey(ak_) error = %v", err)
			}
			plaintext, hash, prefix, suffix := k.Plaintext.Reveal(), k.Hash, k.DisplayPrefix, k.DisplaySuffix

			if len(plaintext) < 3 || plaintext[:3] != "ak_" {
				t.Fatalf("key does not start with ak_")
			}
			randomPart := plaintext[3:]
			if len(randomPart) < 64 {
				t.Fatalf("random portion length %d < 64", len(randomPart))
			}
			if _, err := hex.DecodeString(randomPart); err != nil {
				t.Fatalf("random portion is not valid hex: %v", err)
			}
			if prefix != plaintext[:8] {
				t.Fatalf("prefix mismatch")
			}
			if suffix != plaintext[len(plaintext)-4:] {
				t.Fatalf("suffix mismatch")
			}
			if _, dup := plaintexts[plaintext]; dup {
				t.Fatalf("duplicate plaintext")
			}
			plaintexts[plaintext] = struct{}{}
			if _, dup := hashes[hash.Reveal()]; dup {
				t.Fatalf("duplicate hash")
			}
			hashes[hash.Reveal()] = struct{}{}
		}
	})
}

// mustAPIKey generates an "ak_" key and returns the four parts a test stores
// or presents.
func mustAPIKey(tb testing.TB) (plaintext string, hash Hash, prefix, suffix string) {
	tb.Helper()
	k, err := GenerateAPIKey("ak_")
	if err != nil {
		tb.Fatalf("GenerateAPIKey(ak_) error = %v", err)
	}
	return k.Plaintext.Reveal(), k.Hash, k.DisplayPrefix, k.DisplaySuffix
}

func TestGenerateAPIKeyPrefix(t *testing.T) {
	t.Parallel()
	for _, prefix := range []string{"", "ak_", "AZaz09_", "Abcd_0123456789x"} {
		t.Run("accepts "+prefix, func(t *testing.T) {
			t.Parallel()
			if err := ValidateKeyPrefix(prefix); err != nil {
				t.Errorf("ValidateKeyPrefix(%q) = %v, want nil", prefix, err)
			}
			k, err := GenerateAPIKey(prefix)
			if err != nil {
				t.Fatalf("GenerateAPIKey(%q) error = %v, want nil", prefix, err)
			}
			plaintext := k.Plaintext.Reveal()
			random, ok := strings.CutPrefix(plaintext, prefix)
			if !ok {
				t.Fatalf("plaintext %q does not start with %q", plaintext, prefix)
			}
			if b, err := hex.DecodeString(random); err != nil || len(b) != 32 {
				t.Errorf("plaintext after the prefix = %q, want 64 hex characters", random)
			}
			if !k.Hash.Equal(APIKeyHash(plaintext)) {
				t.Errorf("Hash = %s, want APIKeyHash(plaintext)", k.Hash.Reveal())
			}
			if len(k.DisplayPrefix) != 8 || k.DisplayPrefix != plaintext[:8] {
				t.Errorf("DisplayPrefix = %q, want the first 8 bytes of %q", k.DisplayPrefix, plaintext)
			}
			if k.DisplaySuffix != plaintext[len(plaintext)-4:] {
				t.Errorf("DisplaySuffix = %q, want the last 4 bytes of %q", k.DisplaySuffix, plaintext)
			}
			for i := range len(k.DisplayPrefix) {
				if k.DisplayPrefix[i] >= utf8.RuneSelf {
					t.Errorf("DisplayPrefix = %q, want ASCII only", k.DisplayPrefix)
				}
			}
		})
	}
	refused := map[string]string{
		"17 bytes":            "Abcd_0123456789xy",
		"non-ASCII":           "ключ_",
		"hyphen":              "ak-",
		"space":               "ak ",
		"NUL":                 "ak\x00",
		"slash below digits":  "ak/",
		"colon above digits":  "ak:",
		"at below upper":      "ak@",
		"bracket above upper": "ak[",
		"backtick below low":  "ak`",
		"brace above lower":   "ak{",
	}
	for name, prefix := range refused {
		t.Run("refuses "+name, func(t *testing.T) {
			t.Parallel()
			if err := ValidateKeyPrefix(prefix); !errors.Is(err, ErrInvalidKeyPrefix) {
				t.Errorf("ValidateKeyPrefix(%q) = %v, want ErrInvalidKeyPrefix", prefix, err)
			}
			k, err := GenerateAPIKey(prefix)
			if !errors.Is(err, ErrInvalidKeyPrefix) {
				t.Errorf("GenerateAPIKey(%q) error = %v, want ErrInvalidKeyPrefix", prefix, err)
			}
			if !k.Plaintext.IsZero() || !k.Hash.IsZero() || k.DisplayPrefix != "" || k.DisplaySuffix != "" {
				t.Errorf("GenerateAPIKey(%q) = %+v, want the zero GeneratedKey", prefix, k)
			}
		})
	}
}

func TestGenerateAPIKeyPrinting(t *testing.T) {
	t.Parallel()
	k, err := GenerateAPIKey("ak_")
	if err != nil {
		t.Fatalf("GenerateAPIKey(ak_) error = %v", err)
	}
	for name, v := range map[string]any{"value": k, "pointer": &k} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkMasked(t, v, k.Plaintext.Reveal())
			checkMasked(t, v, k.Hash.Reveal())
		})
	}
	t.Run("type_graph", func(t *testing.T) {
		t.Parallel()
		checkTypes(t, printcheck.Allow{Fields: []string{"access.GeneratedKey.DisplayPrefix", "access.GeneratedKey.DisplaySuffix"}},
			reflect.TypeFor[*GeneratedKey]())
	})
}
