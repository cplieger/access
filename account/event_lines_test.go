package account_test

import (
	"log/slog"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
)

// TestEachEventHasItsLine: the names of docs/log-lines.md have one form, so that one
// alert rule fits every app. Only the kind a store writes while the app is stopped
// has none.
func TestEachEventHasItsLine(t *testing.T) {
	t.Parallel()
	form := regexp.MustCompile(`^auth\.[a-z_]+\.[a-z_]+$`)
	seen := map[string]account.EventKind{}
	for _, k := range account.EventKinds() {
		logger, rec := capture.New()
		wrote := account.WriteEventLine(k, logger)
		recs := rec.Records("")
		if k == account.EventAccountsRestored {
			if wrote {
				t.Errorf("%s has a line, want none: OnEvent never hears of it", k)
			}
			continue
		}
		if !wrote || len(recs) != 1 {
			t.Errorf("%s has %d lines, want one", k, len(recs))
			continue
		}
		name := recs[0].Message
		if !form.MatchString(name) {
			t.Errorf("%s is called %q, want auth.<object>.<event>", k, name)
		}
		if other, taken := seen[name]; taken {
			t.Errorf("%s and %s are both called %q", k, other, name)
		}
		seen[name] = k
		want := slog.LevelInfo
		if k == account.EventMethodLocked || k == account.EventPasswordAttacked {
			want = slog.LevelWarn
		}
		if recs[0].Level != want {
			t.Errorf("%s is written at %s, want %s", name, recs[0].Level, want)
		}
	}
}

// TestALineNamesThePerson: whoever reads the app's log to see who signed in finds the name
// there. What a browser says of itself stands in the security log alone.
func TestALineNamesThePerson(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	c := localClient
	c.UserAgent = "Browser/1"
	c.Peer = netip.MustParseAddr("192.0.2.7")
	if _, err := p.login(t.Context(), c, "alice@home", goodPassword); err != nil {
		t.Fatalf("PasswordLogin: %v", err)
	}
	lines := p.logs.Records("auth.sign_in.succeeded")
	if len(lines) != 1 {
		t.Fatalf("%d lines for one sign-in, want one", len(lines))
	}
	got := attrsOf(&lines[0])
	for key, want := range map[string]string{"username": "alice@home", "client_ip": "192.0.2.7", "method": string(access.MethodPassword), "new_browser": "true"} {
		if got[key].String() != want {
			t.Errorf("%s = %q, want %q", key, got[key], want)
		}
	}
	if got["user_id"].Int64() != u.ID || got["log_seq"].Uint64() == 0 {
		t.Errorf("user_id = %v and log_seq = %v, want %d and the entry's number", got["user_id"], got["log_seq"], u.ID)
	}
	if _, has := got["by_user_id"]; has {
		t.Error("the line names who did it beside the person themselves")
	}
	if text := recordText(lines[0]); strings.Contains(text, "Browser/1") {
		t.Errorf("the line %q says what the browser is called", text)
	}
}

// TestALineNamesWhoseSessionRanOut: the security log does not hold this event, so the line
// is all there is.
func TestALineNamesWhoseSessionRanOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPW(t, pwOptions{edit: withInterval})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		if _, err := p.login(t.Context(), localClient, "alice@home", goodPassword); err != nil {
			t.Fatalf("PasswordLogin: %v", err)
		}
		for range 200 {
			if tick(); len(p.logs.Records("auth.session.expired")) > 0 {
				break
			}
		}
		lines := p.logs.Records("auth.session.expired")
		if len(lines) != 1 {
			t.Fatalf("%d lines for one session, want one", len(lines))
		}
		if got := attrsOf(&lines[0]); got["user_id"].Int64() != u.ID || got["username"].String() != "alice@home" {
			t.Errorf("user_id = %v, username = %v; want alice", got["user_id"], got["username"])
		}
	})
}

// TestALineNamesWhoDidIt: a change by an admin names both.
func TestALineNamesWhoDidIt(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	if err := p.mem.SetRecoveryCode(t.Context(), access.RecoveryCode{UserID: u.ID, Hash: someHash}); err != nil {
		t.Fatalf("SetRecoveryCode: %v", err)
	}
	if err := p.svc.ResetSecondFactor(t.Context(), socket, u.ID); err != nil {
		t.Fatalf("ResetSecondFactor: %v", err)
	}
	lines := p.logs.Records("auth.second_factor.reset")
	if len(lines) != 1 {
		t.Fatalf("%d lines for one reset, want one", len(lines))
	}
	if got := attrsOf(&lines[0]); got["channel"].String() == "" || got["user_id"].Int64() != u.ID {
		t.Errorf("channel = %v and user_id = %v, want the command's channel and %d", got["channel"], got["user_id"], u.ID)
	}
}
