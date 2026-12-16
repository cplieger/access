package webauthn

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/cplieger/access"
)

// TestRefusalsQuoteNoResponseBytes: a Go caller hands the finish body to
// the engine with no wire stage in front, so each parse of it (the
// response JSON, clientDataJSON, the attestation format) refuses with its
// fixed reason and never the bytes it refused (security.md "Secrets").
func TestRefusalsQuoteNoResponseBytes(t *testing.T) {
	t.Parallel()
	const canary = "sk-canary-5ec7e7f00d"
	repeated := []byte(fmt.Sprintf("{%q:%q,%q:%q}", canary, canary, canary, canary))
	origin, err := access.ParseOrigin("https://example.com")
	if err != nil {
		t.Fatalf("ParseOrigin: %v", err)
	}
	_, errReg := parseRegistrationResponse(repeated)
	_, errAssert := parseAssertionResponse(repeated)
	_, errClient := verifyClientData(repeated, clientDataGet, []byte("challenge"), origin)
	errFormat := (&attestationObject{format: canary}).verifyStatement(nil, [sha256.Size]byte{})
	for name, err := range map[string]error{"registration": errReg, "assertion": errAssert, "clientDataJSON": errClient, "format": errFormat} {
		if err == nil || strings.Contains(err.Error(), canary) {
			t.Errorf("%s refusal = %v, want one quoting none of the response", name, err)
		}
	}
}
