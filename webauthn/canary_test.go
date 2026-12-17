package webauthn

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/ceremonyfail"
	"github.com/cplieger/access/internal/wiring"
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

// canaryReader fails every read with an error quoting the canary, as a
// request body's reader may quote what it refused (a malformed chunk or
// trailer) or a deadline may cut it.
type canaryReader struct{ err error }

func (r canaryReader) Read([]byte) (int, error) { return 0, r.err }

// TestReadFailureQuotesNoResponseBytes: a reader's own error text never
// reaches a finish's refusal through either public finish, while a
// cancelled or expired context stays recognisable by errors.Is.
func TestReadFailureQuotesNoResponseBytes(t *testing.T) {
	t.Parallel()
	const canary = "sk-canary-5ec7e7f00d"
	set := testSet(t, testRelyingParty(t))
	u, _ := optionsUser()
	now := time.Now()
	for _, tc := range []struct {
		name string
		err  error
		is   error
	}{
		{"reader text", errors.New("malformed trailer " + canary), nil},
		{"cancelled", fmt.Errorf("read %s: %w", canary, context.Canceled), context.Canceled},
		{"deadline", fmt.Errorf("read %s: %w", canary, context.DeadlineExceeded), context.DeadlineExceeded},
	} {
		_, errReg := set.FinishRegistration(u, wiring.Ceremony{}, canaryReader{tc.err}, now)
		_, errAssert := set.FinishAssertion(t.Context(), wiring.Ceremony{}, canaryReader{tc.err}, nil, now)
		for name, err := range map[string]error{"registration": errReg, "assertion": errAssert} {
			if err == nil || strings.Contains(err.Error(), canary) {
				t.Errorf("%s: %s finish = %v, want a refusal quoting none of the reader's text", tc.name, name, err)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("%s: %s finish = %v, want errors.Is %v", tc.name, name, err, tc.is)
			}
		}
	}
}

// TestFinishRefusalsAreMarked: every refusal either finish answers is a
// *ceremonyfail.Error, the one error a finish route answers with its
// ceremony's code (WebAuthn §7.1 and §7.2 refuse a response failing any
// step); a sentinel inside it still matches.
func TestFinishRefusalsAreMarked(t *testing.T) {
	t.Parallel()
	set := testSet(t, testRelyingParty(t))
	u, _ := optionsUser()
	now := time.Now()
	for name, body := range map[string]func() io.Reader{
		"unread":    func() io.Reader { return canaryReader{errors.New("cut")} },
		"malformed": func() io.Reader { return strings.NewReader("{}") },
		"too_large": func() io.Reader { return strings.NewReader(strings.Repeat("a", access.MaxPasskeyResponseBytes+1)) },
	} {
		_, errReg := set.FinishRegistration(u, wiring.Ceremony{}, body(), now)
		_, errAssert := set.FinishAssertion(t.Context(), wiring.Ceremony{}, body(), nil, now)
		for finish, err := range map[string]error{"registration": errReg, "assertion": errAssert} {
			if _, marked := errors.AsType[*ceremonyfail.Error](err); !marked {
				t.Errorf("%s: %s finish = %v, want a *ceremonyfail.Error", name, finish, err)
			}
		}
		if name == "too_large" && !errors.Is(errReg, access.ErrPasskeyResponseTooLarge) {
			t.Errorf("too_large: registration finish = %v, want errors.Is ErrPasskeyResponseTooLarge", errReg)
		}
	}
}
