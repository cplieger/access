package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
)

// TestAccountWindowAnswersAsWrongPassword is the standard's rule 1.7 for
// the account's window of attempts without a device cookie: once others
// filled it, a sign-in on the name answers as one on a fresh name, the
// right password included. It is ErrInvalidCredentials with no
// *ratelimit.RefusedError, it takes the IP's slot as a failed attempt
// does, and it adds nothing to the failure count.
func TestAccountWindowAnswersAsWrongPassword(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{limiter: func(c *ratelimit.Config) {
		c.Account = ratelimit.Rate{Limit: 2, Window: time.Hour}
		c.IP = ratelimit.Rate{Limit: 3, Window: time.Hour}
	}})
	passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	for i := range 2 {
		if _, err := p.login(t.Context(), clientAt(10+i), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("failure %d from another address = %v, want ErrInvalidCredentials", i, err)
		}
	}
	before, _ := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword, false)
	prober := clientAt(1)
	for _, tc := range []struct{ name, username, password, reason string }{
		{"full_right_password", "alice@home", goodPassword, failreason.AccountLimited},
		{"full_wrong_password", "alice@home", wrongPassword, failreason.AccountLimited},
		{"fresh_name", "nobody", goodPassword, ""},
	} {
		_, err := p.login(t.Context(), prober, tc.username, tc.password)
		if _, limited := errors.AsType[*ratelimit.RefusedError](err); limited || !errors.Is(err, account.ErrInvalidCredentials) || err.Error() != account.ErrInvalidCredentials.Error() {
			t.Errorf("%s = %v, want ErrInvalidCredentials and no RefusedError: a full window must answer as a fresh name", tc.name, err)
		}
		if got := failreason.Of(err); got != tc.reason {
			t.Errorf("%s's audit reason = %q, want %q", tc.name, got, tc.reason)
		}
	}
	if after, _ := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword, false); after.Count != before.Count || after.Locked != before.Locked {
		t.Errorf("alice's record = %+v after the refused attempts, want it as before, %+v", after, before)
	}
	for _, username := range []string{"carol@home", "alice@home"} {
		_, err := p.login(t.Context(), prober, username, goodPassword)
		if refused, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || refused.Dimension != "ip" {
			t.Errorf("%s after three attempts from the address = %v, want the IP's refusal: a refused attempt takes the IP's slot as a failed one does", username, err)
		}
	}
}

// TestDefaultAccountRateMasksBeforeLock is the default account rate's
// reason: it sits below FailureCap, so FailureCap failures without a device
// cookie in one window, each from its own address, count the rate and are
// masked past it, and the password stays unlocked.
func TestDefaultAccountRateMasksBeforeLock(t *testing.T) {
	t.Parallel()
	d := ratelimit.DefaultConfig()
	if d.Account.Limit >= account.FailureCap {
		t.Fatalf("DefaultConfig().Account.Limit = %d, want below FailureCap %d", d.Account.Limit, account.FailureCap)
	}
	p := newPW(t, pwOptions{limiter: func(c *ratelimit.Config) {
		c.IP, c.Account, c.Device = d.IP, d.Account, d.Device
	}})
	passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	for i := range account.FailureCap {
		if _, err := p.login(t.Context(), clientAt(10+i), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("failure %d = %v, want ErrInvalidCredentials", i, err)
		}
	}
	if rec, _ := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword, false); rec.Count != d.Account.Limit || rec.Locked {
		t.Errorf("alice's untrusted record after %d failures = %+v, want count %d, unlocked", account.FailureCap, rec, d.Account.Limit)
	}
}
