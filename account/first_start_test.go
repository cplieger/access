package account_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// atHome is a client that reached the app from peer, over HTTPS, at host.
func atHome(peer, host string) account.Client {
	c := direct(peer)
	c.Secure = true
	return account.Client{ClientAddr: c, Host: host}
}

// asks reports whether the page would show the field for the code to c, and
// fails when a setup without one says something else. f's hasher is busy, so a
// setup that needs none ends there.
func asks(t *testing.T, f *fixture, c account.Client) bool {
	t.Helper()
	st, err := f.svc.State(t.Context(), c)
	if err != nil || !st.SetupRequired {
		t.Fatalf("State = %+v, %v; want setup required", st, err)
	}
	_, err = f.svc.SetupWithPassword(t.Context(), c, account.SetupPassword{Username: "owner@home", Password: masked.NewSecret(goodPassword)})
	refused := errors.Is(err, account.ErrSetupTokenRequired)
	if !refused && !errors.Is(err, access.ErrHashBusy) {
		t.Fatalf("a setup without a token = %v, want ErrSetupTokenRequired or ErrHashBusy", err)
	}
	if refused != st.SetupTokenRequired {
		t.Errorf("the state says %t, and the setup asks %t", st.SetupTokenRequired, refused)
	}
	return refused
}

// TestFirstStart: who opens a fresh app straight from the home network, by its
// number or as localhost, sets it up without a code, and nobody else does.
func TestFirstStart(t *testing.T) {
	t.Parallel()
	proxied := atHome("192.168.1.2", "192.168.1.9:8443")
	proxied.Direct, proxied.Forwarded = false, netip.MustParseAddr("192.168.1.5")
	gateway := func(a netip.Addr) bool { return a == netip.MustParseAddr("172.17.0.1") }
	loopbackToo := func(a netip.Addr) bool { return a.IsLoopback() || gateway(a) }
	found := func(context.Context) bool { return true }
	none := func(context.Context) bool { return false }
	for name, tc := range map[string]struct {
		rule account.Locality
		c    account.Client
		asks bool
	}{
		"by_number":                {rule: account.Locality{Forwarder: gateway}, c: atHome("192.168.1.5", "192.168.1.9:8443")},
		"by_number_ipv6":           {rule: account.Locality{Forwarder: gateway}, c: atHome("fd00::5", "[fd00::9]:8443")},
		"localhost":                {rule: account.Locality{Forwarder: gateway}, c: atHome("127.0.0.1", "localhost:8443")},
		"no_copy_found":            {rule: account.Locality{Forwarder: gateway, Copy: none}, c: atHome("192.168.1.5", "192.168.1.9")},
		"by_a_name":                {rule: account.Locality{Forwarder: gateway}, c: atHome("192.168.1.5", "nas.lan"), asks: true},
		"through_a_proxy":          {rule: account.Locality{Forwarder: gateway}, c: proxied, asks: true},
		"from_outside":             {rule: account.Locality{Forwarder: gateway}, c: atHome("203.0.113.9", "192.168.1.9"), asks: true},
		"through_the_gateway":      {rule: account.Locality{Forwarder: gateway}, c: atHome("172.17.0.1", "172.17.0.2"), asks: true},
		"cannot_tell":              {rule: account.Locality{}, c: atHome("192.168.1.5", "192.168.1.9"), asks: true},
		"a_program_beside_the_app": {rule: account.Locality{Forwarder: loopbackToo}, c: atHome("127.0.0.1", "localhost"), asks: true},
		"a_copy_found":             {rule: account.Locality{Forwarder: gateway, Copy: found}, c: atHome("192.168.1.5", "192.168.1.9"), asks: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{rules: rulesWith(func(r *account.Rules) { r.SetupTokenRequired = tc.rule.TokenRequired }), edit: withBusyHasher(t)})
			if got := asks(t, f, tc.c); got != tc.asks {
				t.Errorf("the code is asked: %t, want %t", got, tc.asks)
			}
			// A code printed on the server asks nobody who needed none.
			if _, err := f.svc.IssueSetupToken(t.Context(), account.OutOfBand("cli"), 0); err != nil {
				t.Fatal(err)
			}
			if got := asks(t, f, tc.c); got != tc.asks {
				t.Errorf("the code is asked after one was printed: %t, want %t", got, tc.asks)
			}
		})
	}
}

// TestCopyIsLookedForLast: only somebody at home makes the app read its folder.
func TestCopyIsLookedForLast(t *testing.T) {
	t.Parallel()
	looked := 0
	l := account.Locality{Forwarder: noForwarder, Copy: func(context.Context) bool { looked++; return false }}
	for _, c := range []account.Client{atHome("203.0.113.9", "192.168.1.9"), atHome("192.168.1.5", "nas.lan")} {
		l.TokenRequired(t.Context(), c)
	}
	if looked != 0 {
		t.Errorf("a stranger made the app look %d times", looked)
	}
	if l.TokenRequired(t.Context(), atHome("192.168.1.5", "192.168.1.9")) || looked != 1 {
		t.Errorf("somebody at home: looked %d times, want once and no code", looked)
	}
}

// TestAccountsReset: after a reset on the server the code is asked at home
// too, also once the printed one has run out, until somebody has set the app up.
func TestAccountsReset(t *testing.T) {
	t.Parallel()
	home := atHome("192.168.1.5", "192.168.1.9")
	rule := rulesWith(func(r *account.Rules) { r.SetupTokenRequired = account.Locality{Forwarder: noForwarder}.TokenRequired })
	host := account.OutOfBand("cli")

	busy := newFixture(t, options{rules: rule, edit: withBusyHasher(t)})
	if _, err := busy.svc.AccountsReset(t.Context(), host, 0); err != nil {
		t.Fatalf("AccountsReset: %v", err)
	}
	if !asks(t, busy, home) {
		t.Error("nobody is asked for the code after a reset")
	}
	if n, err := busy.mem.CleanupExpiredOneTimeTokens(t.Context(), time.Now().Add(48*time.Hour)); err != nil || n != 1 {
		t.Fatalf("CleanupExpiredOneTimeTokens = %d, %v; want the printed one", n, err)
	}
	if !asks(t, busy, home) {
		t.Error("nobody is asked for the code once the printed one has run out")
	}

	f := newFixture(t, options{rules: rule})
	token, err := f.svc.AccountsReset(t.Context(), host, 0)
	if err != nil {
		t.Fatalf("AccountsReset: %v", err)
	}
	log := logOf(t, f.mem)
	if len(log) != 2 || log[0].Event.Kind != account.EventAccountsReset || log[1].Event.Kind != account.EventSetupTokenIssued || log[0].Event.Actor.OutOfBand != "cli" {
		t.Errorf("the log = %+v, want the reset and then the token, by cli", log)
	}
	if _, err := completed(f.svc.SetupWithPassword(t.Context(), home, account.SetupPassword{Token: token, Username: "owner@home", Password: masked.NewSecret(goodPassword)})); err != nil {
		t.Fatalf("SetupWithPassword with the printed code: %v", err)
	}
	if st, err := f.svc.State(t.Context(), home); err != nil || st.SetupRequired || st.SetupTokenRequired {
		t.Errorf("State after the setup = %+v, %v; want nothing asked", st, err)
	}
	if _, err := f.svc.AccountsReset(t.Context(), host, 0); !errors.Is(err, account.ErrSetupComplete) {
		t.Errorf("AccountsReset with an owner = %v, want ErrSetupComplete", err)
	}
}

// TestResetMarkOutlivesTheLog: the log removes an entry once it is old or one
// too many, and the code is asked all the same.
func TestResetMarkOutlivesTheLog(t *testing.T) {
	t.Parallel()
	for name, prune := range map[string]account.LogPrune{
		"by_age":   {Class: account.LogClassChange, Before: time.Now().Add(time.Hour), Limit: 10},
		"by_count": {Class: account.LogClassChange, Keep: 1, Limit: 10},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{rules: rulesWith(func(r *account.Rules) { r.SetupTokenRequired = account.Locality{Forwarder: noForwarder}.TokenRequired }), edit: withBusyHasher(t)})
			if _, err := f.svc.AccountsReset(t.Context(), account.OutOfBand("cli"), 0); err != nil {
				t.Fatal(err)
			}
			if n, err := f.mem.PruneLog(t.Context(), prune); err != nil || n == 0 {
				t.Fatalf("PruneLog = %d, %v", n, err)
			}
			if !asks(t, f, atHome("192.168.1.5", "192.168.1.9")) {
				t.Error("nobody is asked for the code once the log has lost the reset")
			}
		})
	}
}

// TestAccountsResetWantsANewStore: only a command on the server records a
// reset, and only in a store that holds nothing yet.
func TestAccountsResetWantsANewStore(t *testing.T) {
	t.Parallel()
	host := account.OutOfBand("cli")
	for name, fill := range map[string]func(t *testing.T, f *fixture) error{
		"somebody_of_a_backup": func(t *testing.T, f *fixture) error {
			return f.mem.CreateUser(t.Context(), &access.User{Username: "alice@home", CreatedAt: time.Now()})
		},
		"a_log": func(t *testing.T, f *fixture) error {
			_, err := f.svc.IssueSetupToken(t.Context(), host, 0)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{})
			if err := fill(t, f); err != nil {
				t.Fatal(err)
			}
			before := len(logOf(t, f.mem))
			if _, err := f.svc.AccountsReset(t.Context(), host, 0); err == nil {
				t.Error("AccountsReset took a store that is not new")
			}
			if after := len(logOf(t, f.mem)); after != before {
				t.Errorf("it wrote %d log entries, want none", after-before)
			}
		})
	}
	f := newFixture(t, options{})
	u := &access.User{ID: 1, Username: "alice@home", Owner: true, Enabled: true}
	if _, err := f.svc.AccountsReset(t.Context(), account.As(access.Principal{User: u, SessionID: "s"}), 0); err == nil {
		t.Error("AccountsReset by a person was taken")
	}
}
