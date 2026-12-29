package account_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/cplieger/access/account"
)

// TestNamePrint: the print is the first 16 hex digits of HMAC-SHA256 (RFC 2104)
// over "n" and the canonical name, under this store's failure key.
func TestNamePrint(t *testing.T) {
	t.Parallel()
	print := func(key []byte, name string) string {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("n" + name))
		return hex.EncodeToString(mac.Sum(nil))[:16]
	}
	other := []byte("another-test-failure-key-32bytes")
	one := newFixture(t, options{})
	two := newFixture(t, options{edit: func(c *account.Config) { c.FailureKey = slices.Clone(other) }})
	if got, want := one.svc.NamePrint("Hunter2@Home"), print(testFailureKey, "hunter2@home"); got != want {
		t.Errorf("NamePrint = %q, want %q", got, want)
	}
	if got, want := two.svc.NamePrint("hunter2@home"), print(other, "hunter2@home"); got != want {
		t.Errorf("NamePrint under another key = %q, want %q", got, want)
	}
	if got := one.svc.NamePrint("no\x00name"); got != "" {
		t.Errorf("NamePrint of a refused name = %q, want nothing", got)
	}
}
