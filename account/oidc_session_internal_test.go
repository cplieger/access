package account

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// RFC 6265bis §5.6: a user agent drops a cookie whose name and value pass
// 4096 bytes. The largest continuation (a 255-byte subject, the OpenID
// Connect Core 1.0 §2 bound, a 64-byte session ID and SHA-256 digests) seals
// under access.MaxSealPayload into a cookie under the longest name.
func TestContinuationFits(t *testing.T) {
	t.Parallel()
	digest := make([]byte, 32)
	largest := continuation{
		At: time.Now(), Intent: wiring.OIDCStepUp, Subject: strings.Repeat("s", 255),
		SessionID: strings.Repeat("f", 64), Digest: digest, Binding: digest, Admit: digest, UserID: 1<<63 - 1,
	}
	payload, err := json.Marshal(largest)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if len(payload) > access.MaxSealPayload {
		t.Fatalf("the largest continuation is %d bytes, over access.MaxSealPayload %d", len(payload), access.MaxSealPayload)
	}
	sealed, err := access.NewEphemeralSealer().Seal(continuePurpose, payload, time.Now().Add(continueLifetime))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	session := access.CookieConfig{Name: strings.Repeat("n", access.MaxCookieNameBytes)}
	cfg := session.Derive("oidc_continue", http.SameSiteLaxMode)
	if n := len(cfg.CookieName(true)) + len(sealed); n > maxCookieBytes {
		t.Errorf("the largest continuation cookie's name and value are %d bytes, want at most %d", n, maxCookieBytes)
	}
}
