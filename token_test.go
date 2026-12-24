package access

import (
	"testing"
)

func TestGenerateOpaqueToken(t *testing.T) {
	t.Parallel()
	plain, hash := GenerateOpaqueToken()
	if len(plain.Reveal()) != 64 { // 32 bytes hex-encoded
		t.Errorf("GenerateOpaqueToken() plaintext length = %d, want 64", len(plain.Reveal()))
	}
	if got := HexSHA256(plain.Reveal()); got != hash.Reveal() {
		t.Errorf("HexSHA256(plaintext) = %q, want the returned hash %q", got, hash.Reveal())
	}
}
