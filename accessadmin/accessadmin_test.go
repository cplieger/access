package accessadmin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessadmin"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/ownersock"
)

const password = "correct horse battery staple"

// host is an app with an admin socket, and its command line.
type host struct {
	store    accesstest.DirectStore
	accounts *account.Service
	authn    *access.Authenticator
	socket   string
	logs     *logs
	address  func(ctx context.Context, to string) (account.RulesImpact, error)
	newKey   func(ctx context.Context) (int, error)                          // Config.NewKey
	proxy    func(ctx context.Context, proxy string) ([]errcode.Code, error) // Config.AddProxy
	reset    func(ctx context.Context) error                                 // Config.ResetReach
	open     bool                                                            // the accounts are open
}

func newHost(t *testing.T, edit ...func(*host)) *host {
	t.Helper()
	h := &host{store: accesstest.Direct(accesstest.NewMemStore()), logs: &logs{}, open: true}
	for _, f := range edit {
		f(h)
	}
	logger := slog.New(slog.NewTextHandler(h.logs, nil))
	var err error
	if h.authn, err = access.New(h.store, access.Config{Logger: logger, Cookie: access.CookieConfig{Name: "accessadmin_session"}}); err != nil {
		t.Fatal(err)
	}
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		t.Fatal(err)
	}
	limits := ratelimit.DefaultConfig()
	limiter, err := ratelimit.New(t.Context(), limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limiter.Shutdown(context.Background()) })
	h.accounts, err = account.New(t.Context(), account.Config{
		Store: h.store, Policy: account.RightsPolicy{}, Authenticator: h.authn, Hasher: hasher, Limiter: limiter, Logger: logger,
		Rules: func(context.Context, account.Tx) (account.Rules, error) {
			return account.Rules{HTTPSOrigin: "https://app.example"}, nil
		},
		Rights: []account.Right{{Name: access.RightView}, {Name: access.RightCommands}, {Name: access.RightUsers}, {Name: access.RightAPIKeys}, {Name: access.RightSignIn}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.accounts.Shutdown(context.Background()) })
	mux := http.NewServeMux()
	mux.Handle(accessadmin.Path, accessadmin.Handler(accessadmin.Config{Program: "app", Logger: logger, Accounts: func() *account.Service {
		if h.open {
			return h.accounts
		}
		return nil
	}, SetAddress: func(ctx context.Context, to string) (account.RulesImpact, error) { return h.address(ctx, to) }, NewKey: h.newKey, AddProxy: h.proxy, ResetReach: h.reset}))
	h.socket = filepath.Join(t.TempDir(), "admin", "s")
	ln, err := ownersock.Listen(ownersock.Config{Path: h.socket, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux, ConnContext: ownersock.ConnContext, ReadHeaderTimeout: time.Minute}
	served := make(chan struct{})
	go func() { defer close(served); _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); <-served })
	return h
}

// run is one command line: its exit code, what a script gets and what a person
// reads.
func (h *host) run(t *testing.T, args ...string) (code int, out, say string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code = accessadmin.Run(t.Context(), accessadmin.Command{Program: "app", Socket: h.socket, Args: args, Stdout: &stdout, Stderr: &stderr})
	return code, stdout.String(), stderr.String()
}

// secret runs a command that makes one, which stands alone in what a script
// gets, and nowhere else.
func (h *host) secret(t *testing.T, args ...string) masked.Secret {
	t.Helper()
	code, out, say := h.run(t, args...)
	secret := strings.TrimSuffix(out, "\n")
	if code != 0 || secret == "" || strings.ContainsAny(secret, " \n") {
		t.Fatalf("%v = %d, %q, %q; want 0 and the secret alone", args, code, out, say)
	}
	if strings.Contains(say, secret) || h.logs.contains(secret) {
		t.Errorf("%v: the secret stands in the texts or the log too", args)
	}
	return masked.NewSecret(secret)
}

func (h *host) user(t *testing.T, name string, owner bool, rights ...string) *access.User {
	t.Helper()
	u := &access.User{Username: name, Owner: owner, Rights: rights, Enabled: true, CreatedAt: time.Now()}
	if err := h.store.CreateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

var client = account.Client{Secure: true}

// TestTheFirstStart: the code from the server makes the owner, and afterwards
// there is no other.
func TestTheFirstStart(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	earlier := h.secret(t, "setup-token")
	token := h.secret(t, "setup-token")
	set := account.SetupPassword{Username: "alice@home", Password: masked.NewSecret(password), Token: earlier}
	if _, err := h.accounts.SetupWithPassword(t.Context(), client, set); err == nil {
		t.Error("the earlier code still works")
	}
	set.Token = token
	if _, err := h.accounts.SetupWithPassword(t.Context(), client, set); err != nil {
		t.Fatalf("the setup with the code = %v", err)
	}
	if code, out, say := h.run(t, "setup-token"); code != 1 || out != "" || !strings.Contains(say, "(setup_complete)") {
		t.Errorf("setup-token afterwards = %d, %q, %q; want it refused", code, out, say)
	}
}

// TestSomebodyCannotSignIn: a password from the server opens the owner's
// account once, and they set their own.
func TestSomebodyCannotSignIn(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	alice := h.user(t, "alice@home", true)
	temporary := h.secret(t, "temporary-password", "ALICE@home")
	out, err := h.accounts.PasswordLogin(t.Context(), client, account.Credentials{Username: "alice@home", Password: temporary})
	if err != nil || out.Pending == nil || out.Pending.Next != account.NextSetCredential {
		t.Fatalf("the sign-in with it = %+v, %v; want a password of her own asked", out.Pending, err)
	}
	if _, err := h.accounts.SetCredentialPassword(t.Context(), client, out.Pending.Ticket, masked.NewSecret(password)); err != nil {
		t.Fatalf("her own password = %v", err)
	}
	if out, err = h.accounts.PasswordLogin(t.Context(), client, account.Credentials{Username: "alice@home", Password: masked.NewSecret(password)}); err != nil || out.SignedIn.User == nil {
		t.Errorf("the sign-in with it = %+v, %v", out, err)
	}
	entries, err := h.store.ListLog(t.Context(), account.LogRange{Limit: 20})
	if err != nil || !slices.ContainsFunc(entries, func(e account.LogEntry) bool {
		return e.Event.Kind == account.EventTemporaryPasswordSet && e.Event.UserID == alice.ID && e.Event.Actor.OutOfBand != ""
	}) {
		t.Errorf("the security log = %+v, %v; want that the server gave it", entries, err)
	}
}

// TestAKeyForAServerWithoutABrowser: it does what it was made for and nothing else,
// and what it may do is for whoever runs the server to say.
func TestAKeyForAServerWithoutABrowser(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	h.user(t, "alice@home", true)
	key := h.secret(t, "create-key", "--label", "backup job", "--right=view", "--right", "commands")
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example/", http.NoBody)
	r.Header.Set("Authorization", "Bearer "+key.Reveal())
	p, err := h.authn.Authenticate(r)
	if err != nil || !p.May(access.RightCommands) || p.May(access.RightUsers) {
		t.Errorf("the key = %+v, %v; want it to run commands and to manage nobody", p.Rights, err)
	}
	all := h.secret(t, "create-key", "--label", "setup", "--right=users", "--right=api_keys", "--right=sign_in")
	r.Header.Set("Authorization", "Bearer "+all.Reveal())
	if p, err = h.authn.Authenticate(r); err != nil || !p.May(access.RightUsers) || !p.May(access.RightAPIKeys) || !p.May(access.RightSignIn) || p.May(access.RightView) {
		t.Errorf("the key = %+v, %v; want it to have what was named", p.Rights, err)
	}
	h.user(t, "otto@home", true)
	if code, _, say := h.run(t, "create-key", "--label", "another", "--right", "view"); code != 1 || !strings.Contains(say, "(user_required)") {
		t.Errorf("create-key with two owners = %d, %q; want a name asked", code, say)
	}
	h.secret(t, "create-key", "otto@home", "--label", "another", "--right", "view")
}

// TestRefusals: each says what to do and changes nothing.
func TestRefusals(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		args []string
		code string
		says string
		with func(t *testing.T, h *host)
	}{
		"nobody_of_that_name": {args: []string{"temporary-password", "eve@home"}, code: "user_not_found", says: "eve@home"},
		"no_name_at_all":      {args: []string{"temporary-password", "\x01"}, code: "username_invalid"},
		"single_sign_on": {args: []string{"temporary-password", "sso@home"}, code: "sso_linked", says: "app admin relink-oidc sso@home", with: func(t *testing.T, h *host) {
			if err := h.store.SetSSOMode(t.Context(), account.SSOForLinked); err != nil {
				t.Fatal(err)
			}
		}},
		"not_linked":           {args: []string{"relink-oidc", "bob@home"}, code: "not_linked", says: "app admin temporary-password bob@home"},
		"no_second_factor":     {args: []string{"reset-second-factor", "bob@home"}, code: "no_second_factor"},
		"a_key_of_no_owner":    {args: []string{"create-key", "bob@home", "--label", "x", "--right", "view"}, code: "not_an_owner"},
		"a_key_without_rights": {args: []string{"create-key", "--label", "x"}, code: "no_rights", says: "view, commands"},
		"a_key_without_label":  {args: []string{"create-key", "--right", "view"}, code: "label_invalid"},
		"a_right_there_is_not": {args: []string{"create-key", "--label", "x", "--right", "fly"}, code: "unknown_right", says: "view, commands"},
		"the_server_stops": {args: []string{"temporary-password", "bob@home"}, code: "accounts_unavailable", says: "stopping", with: func(t *testing.T, h *host) {
			if err := h.accounts.Shutdown(t.Context()); err != nil {
				t.Fatal(err)
			}
		}},
		"nobody_has_set_it_up": {args: []string{"temporary-password", "alice@home"}, code: "setup_required", says: "app admin setup-token", with: func(t *testing.T, h *host) {
			users, err := h.store.ListUsers(t.Context())
			for i := range users {
				users[i].Enabled, users[i].Owner = false, false
				err = errors.Join(err, h.store.UpdateUser(t.Context(), &users[i]))
			}
			if err != nil {
				t.Fatal(err)
			}
		}},
		"the_accounts_are_shut": {args: []string{"temporary-password", "bob@home"}, code: "accounts_unavailable", with: func(_ *testing.T, h *host) { h.open = false }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHost(t)
			h.user(t, "alice@home", true)
			h.user(t, "bob@home", false, access.RightView)
			sso := h.user(t, "sso@home", false, access.RightView)
			sso.OIDC = access.OIDCIdentity{Issuer: "https://idp.example", Subject: "s"}
			if err := h.store.UpdateUser(t.Context(), sso); err != nil {
				t.Fatal(err)
			}
			if tc.with != nil {
				tc.with(t, h)
			}
			code, out, say := h.run(t, tc.args...)
			if code != 1 || out != "" || !strings.Contains(say, "("+tc.code+")") || !strings.Contains(say, tc.says) {
				t.Errorf("%v = %d, %q, %q; want 1 with %s and %q", tc.args, code, out, say, tc.code, tc.says)
			}
			if entries, err := h.store.ListLog(t.Context(), account.LogRange{Limit: 5}); err != nil || len(entries) != 0 {
				t.Errorf("the security log = %+v, %v; want nothing done", entries, err)
			}
			if h.logs.contains("eve@home") || !h.logs.contains("code="+tc.code) {
				t.Errorf("the log = %s; want the code and no typed name", h.logs)
			}
		})
	}
}

// TestALostSecondFactor and a lost link are taken back for somebody who has
// them.
func TestALostSecondFactor(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	bob := h.user(t, "bob@home", false, access.RightView)
	bob.PasswordHash = access.NewHash("$argon2id$x")
	for what, err := range map[string]error{
		"user": h.store.UpdateUser(t.Context(), bob),
		"code": h.store.SetRecoveryCode(t.Context(), access.RecoveryCode{UserID: bob.ID, Hash: access.NewHash("$argon2id$r"), CreatedAt: time.Now()}),
	} {
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	if code, out, say := h.run(t, "reset-second-factor", "bob@home"); code != 0 || out != "" || !strings.Contains(say, "bob@home") {
		t.Errorf("reset-second-factor = %d, %q, %q", code, out, say)
	}
	if _, there, err := h.store.RecoveryCodeByUserID(t.Context(), bob.ID); err != nil || there {
		t.Errorf("the recovery code is there: %t, %v", there, err)
	}
	bob.OIDC, bob.PasswordHash = access.OIDCIdentity{Issuer: "https://idp.example", Subject: "b"}, access.Hash{}
	if err := h.store.UpdateUser(t.Context(), bob); err != nil {
		t.Fatal(err)
	}
	h.secret(t, "relink-oidc", "bob@home")
	if u, _, err := h.store.UserByID(t.Context(), bob.ID); err != nil || !u.OIDC.IsZero() {
		t.Errorf("the link = %+v, %v; want it gone", u.OIDC, err)
	}
}

// TestATemporaryPasswordLeavesTheKeys: whoever only forgot their password keeps their
// programs running.
func TestATemporaryPasswordLeavesTheKeys(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	h.user(t, "alice@home", true)
	bob := h.user(t, "bob@home", false, access.RightView)
	if err := h.store.CreateAPIKey(t.Context(), &access.Key{UserID: bob.ID, Label: "backup", KeyHash: access.NewHash("sentinel"), Rights: []string{access.RightView}, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if code, out, say := h.run(t, "temporary-password", "bob@home"); code != 0 || out == "" {
		t.Errorf("temporary-password = %d, %q, %q; want a password", code, out, say)
	}
	if keys, err := h.store.ListAPIKeysByUserID(t.Context(), bob.ID); err != nil || len(keys) != 1 {
		t.Errorf("bob has %d API keys (%v), want the one of before", len(keys), err)
	}
}

// TestAKeyBeforeTheSetup: who asks for an API key of an app that nobody has set up is
// told what comes first.
func TestAKeyBeforeTheSetup(t *testing.T) {
	t.Parallel()
	if code, out, say := newHost(t).run(t, "create-key", "--label", "x", "--right", access.RightView); code != 1 || out != "" || !strings.Contains(say, "(no_owner)") || !strings.Contains(say, "app admin setup-token") {
		t.Errorf("create-key = %d, %q, %q; want no_owner and the command for the setup code", code, out, say)
	}
}

// TestSomebodySwitchedOff gets a password that says when it works.
func TestSomebodySwitchedOff(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	h.user(t, "alice@home", true)
	bob := h.user(t, "bob@home", false, access.RightView)
	bob.Enabled = false
	if err := h.store.UpdateUser(t.Context(), bob); err != nil {
		t.Fatal(err)
	}
	if code, out, say := h.run(t, "temporary-password", "bob@home"); code != 0 || out == "" || !strings.Contains(say, "switched off") {
		t.Errorf("temporary-password of somebody switched off = %d, %q, %q; want it to say so", code, out, say)
	}
}

// TestAnotherAddress says what stopped, and what an address is.
func TestAnotherAddress(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	var saved []string
	h.address = func(_ context.Context, to string) (account.RulesImpact, error) {
		switch to {
		case "notes":
			return account.RulesImpact{}, errcode.FieldErrors{{Path: "address", Code: errcode.FieldPattern}}
		case "https://full.example.org":
			return account.RulesImpact{}, errcode.FieldErrors{{Path: "aliases", Code: errcode.FieldRange}}
		}
		saved = append(saved, to)
		return account.RulesImpact{Passkeys: 3, LockedOut: 1}, nil
	}
	if code, out, say := h.run(t, "set-address", "https://notes.example.org"); code != 0 || out != "" || !strings.Contains(say, "https://notes.example.org now") || !strings.Contains(say, "any more: 3.") || !strings.Contains(say, "left: 1.") {
		t.Errorf("set-address = %d, %q, %q", code, out, say)
	}
	if code, _, say := h.run(t, "set-address", "none"); code != 0 || !strings.Contains(say, "no address now") {
		t.Errorf("set-address none = %d, %q", code, say)
	}
	if code, _, say := h.run(t, "set-address", "notes"); code != 1 || !strings.Contains(say, "(address_invalid)") {
		t.Errorf("set-address notes = %d, %q", code, say)
	}
	if code, _, say := h.run(t, "set-address", "https://full.example.org"); code != 1 || !strings.Contains(say, "(too_many_names)") {
		t.Errorf("set-address with a full list = %d, %q", code, say)
	}
	if want := []string{"https://notes.example.org", ""}; !slices.Equal(saved, want) {
		t.Errorf("saved %q, want %q", saved, want)
	}
}

// savedError is what an app answers whose save is on the disk and not in force.
type savedError struct{}

func (savedError) Error() string { return "saved, and not in force yet" }
func (savedError) Saved() bool   { return true }

// TestAProxy is trusted before the address is saved, with what that means, and is taken
// back while the accounts are not open too.
func TestAProxy(t *testing.T) {
	t.Parallel()
	const name, late = "https://notes.example.org", "https://late.example.org"
	var did []string
	h := newHost(t, func(h *host) {
		h.address = func(_ context.Context, to string) (account.RulesImpact, error) {
			switch did = append(did, to); to {
			case "notes":
				return account.RulesImpact{}, errcode.FieldErrors{{Path: "address", Code: errcode.FieldPattern}}
			case late:
				return account.RulesImpact{Passkeys: 2}, fmt.Errorf("signin: %w", savedError{})
			}
			return account.RulesImpact{}, nil
		}
		h.proxy = func(_ context.Context, proxy string) ([]errcode.Code, error) {
			did = append(did, proxy)
			switch proxy {
			case "0.0.0.0/0":
				return nil, errcode.FieldErrors{{Path: "trusted_proxies[0]", Code: errcode.FieldPattern}}
			case "172.20.0.1":
				return nil, errcode.FieldErrors{{Path: "trusted_proxies[0]", Code: "reach_addresses_unread"}}
			case "192.0.2.64":
				return nil, errcode.FieldErrors{{Path: "trusted_proxies", Code: errcode.FieldRange}}
			case "192.0.2.0/24":
				return []errcode.Code{"reach_network_trusted"}, savedError{}
			case "192.0.2.65":
				return nil, errors.New("the disk is full")
			case "172.20.0.0/24":
				return []errcode.Code{"reach_network_trusted", "reach_gateway_trusted", "reach_something_new"}, nil
			}
			return nil, nil
		}
		h.reset = func(context.Context) error { did = append(did, "reset"); return nil }
	})
	for _, tc := range []struct {
		args []string
		code int
		does []string // what the app was asked for, in this order
		says []string
	}{
		{[]string{"set-address", name, "--proxy", "172.20.0.5"}, 0, []string{"172.20.0.5", name}, []string{name + " now", "trusts the proxy 172.20.0.5 now."}},
		{[]string{"set-address", "--proxy=172.20.0.0/24", name}, 0, []string{"172.20.0.0/24", name}, []string{"whole network", "app admin reset-reach, which", "warns: reach_something_new."}},
		{[]string{"set-address", name, "--proxy", "0.0.0.0/0"}, 1, []string{"0.0.0.0/0"}, []string{"(proxy_invalid)"}},
		{[]string{"set-address", name, "--proxy", "172.20.0.1"}, 1, []string{"172.20.0.1"}, []string{"at the moment", "(addresses_unread)"}},
		{[]string{"set-address", name, "--proxy", "192.0.2.64"}, 1, []string{"192.0.2.64"}, []string{"as many proxies", "(too_many_proxies)"}},
		{[]string{"set-address", name, "--proxy", "192.0.2.0/24"}, 1, []string{"192.0.2.0/24"}, []string{"the new setting is saved", "start the app again. This is a whole network", "(not_in_force)"}},
		{[]string{"set-address", name, "--proxy", "192.0.2.65"}, 1, []string{"192.0.2.65"}, []string{"next start", "(internal_error)"}},
		{[]string{"set-address", late, "--proxy", "172.20.0.5"}, 1, []string{"172.20.0.5", late}, []string{"the new setting is saved", "do not work any more: 2.", "trusts the proxy 172.20.0.5 now.", "(not_in_force)"}},
		{[]string{"set-address", "notes", "--proxy", "172.20.0.5"}, 1, []string{"172.20.0.5", "notes"}, []string{"does not work here. The app trusts the proxy 172.20.0.5 now.", "(address_invalid)"}},
		{[]string{"reset-reach"}, 0, []string{"reset"}, []string{"trusts no proxy any more"}},
	} {
		did = nil
		code, out, say := h.run(t, tc.args...)
		if code != tc.code || out != "" || !slices.Equal(did, tc.does) {
			t.Errorf("%v = %d, %q, asked for %q; want %d and %q", tc.args, code, out, did, tc.code, tc.does)
		}
		for _, s := range tc.says {
			if !strings.Contains(say, s) {
				t.Errorf("%v says %q, want %q in it", tc.args, say, s)
			}
		}
	}
	if !h.logs.contains("proxy_trusted=true") {
		t.Error("the log does not say that a proxy is trusted")
	}
	h.open = false
	if code, _, say := h.run(t, "reset-reach"); code != 0 {
		t.Errorf("reset-reach while the accounts are not open = %d, %q", code, say)
	}
	none := newHost(t, func(h *host) {
		h.address = func(context.Context, string) (account.RulesImpact, error) { return account.RulesImpact{}, nil }
	})
	for _, args := range [][]string{{"reset-reach"}, {"set-address", name, "--proxy", "172.20.0.5"}} {
		if code, _, say := none.run(t, args...); code != 1 || !strings.Contains(say, "(no_reach_settings)") {
			t.Errorf("%v of an app without the section = %d, %q", args, code, say)
		}
	}
}

// TestANewKey says how much no longer opens and how people get in, works while the
// accounts are not open, and makes nothing while the old key is there, in its file or in the
// running app alone.
func TestANewKey(t *testing.T) {
	t.Parallel()
	made := 0
	h := newHost(t, func(h *host) {
		h.newKey = func(context.Context) (int, error) {
			switch made++; made {
			case 1:
				return 7, nil
			case 2:
				return 0, accessadmin.ErrKeyThere
			}
			return 0, &accessadmin.KeyGoneError{File: "/config/keys/app.key"}
		}
	})
	h.open = false
	if code, out, say := h.run(t, "new-key"); code != 0 || out != "" || !strings.Contains(say, "may no longer open: 7 at most.") ||
		!strings.Contains(say, "For somebody who has neither, an owner too, use app admin temporary-password --reset-second-factor <user>.") {
		t.Errorf("new-key = %d, %q, %q", code, out, say)
	}
	if code, _, say := h.run(t, "new-key"); code != 1 || !strings.Contains(say, "(key_there)") {
		t.Errorf("new-key with a key there = %d, %q", code, say)
	}
	if code, _, say := h.run(t, "new-key"); code != 1 || !strings.Contains(say, "(key_file_gone)") || !strings.Contains(say, "Do not stop or restart the app") || !strings.Contains(say, "/config/keys/app.key") {
		t.Errorf("new-key while only the app has the key = %d, %q; want the file put back first", code, say)
	}
	if code, _, say := newHost(t).run(t, "new-key"); code != 1 || !strings.Contains(say, "(no_key_file)") {
		t.Errorf("new-key of an app with none = %d, %q", code, say)
	}
	if code, _, _ := h.run(t, "new-key", "alice@home"); code != 2 {
		t.Errorf("new-key for somebody = %d, want 2", code)
	}
}

// TestLogSetup says how the first person gets in, and nothing once somebody has. People
// who came with a backup are nobody yet, and whoever was one of them is told so.
func TestLogSetup(t *testing.T) {
	t.Parallel()
	const open, back = "msg=access.setup.open", "a backup is back"
	for name, tc := range map[string]struct {
		with      func(t *testing.T, h *host)
		want, not []string
		shut      bool // the accounts are not open
	}{
		"a_new_app": {
			want: []string{open, "address=https://notes.example.org", `command="docker exec notes /notes admin setup-token"`, "nobody has an account yet"},
			not:  []string{back},
		},
		"a_backup_is_back": {
			with: func(t *testing.T, h *host) {
				if err := h.store.CreateUser(t.Context(), &access.User{Username: "alice@home", CreatedAt: time.Now()}); err != nil {
					t.Fatal(err)
				}
			},
			want: []string{open, back}, not: []string{"nobody has an account yet"},
		},
		"somebody_is_there": {with: func(t *testing.T, h *host) { h.user(t, "alice@home", true) }, not: []string{open}},
		"not_open":          {shut: true, not: []string{open}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHost(t)
			accounts := h.accounts
			if tc.with != nil {
				tc.with(t, h)
			}
			if tc.shut {
				accounts = nil
			}
			accessadmin.LogSetup(t.Context(), slog.New(slog.NewTextHandler(h.logs, nil)), accounts, "docker exec notes /notes", "https://notes.example.org")
			for _, want := range tc.want {
				if !h.logs.contains(want) {
					t.Errorf("the log does not have %q", want)
				}
			}
			for _, not := range tc.not {
				if h.logs.contains(not) {
					t.Errorf("the log has %q", not)
				}
			}
		})
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

// TestAKeyThatWasNotWritten is there all the same, so the way on is another.
func TestAKeyThatWasNotWritten(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	h.user(t, "alice@home", true)
	var stderr bytes.Buffer
	code := accessadmin.Run(t.Context(), accessadmin.Command{
		Program: "app", Socket: h.socket, Args: []string{"create-key", "--label", "backup", "--right", "view"}, Stdout: fullDisk{}, Stderr: &stderr,
	})
	if code != 1 || !strings.Contains(stderr.String(), `revoke the key "backup"`) {
		t.Errorf("a key on a full disk = %d, %q; want it to say that the key exists", code, stderr.String())
	}
}

// TestCommandLine: arguments that make no command ask nobody.
func TestCommandLine(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{
		"none": nil, "an_unknown_one": {"make-tea"}, "no_user": {"temporary-password"}, "two_users": {"temporary-password", "a", "b"},
		"a_user_too_many": {"setup-token", "a"}, "a_flag_of_another": {"reset-second-factor", "a", "--reset-second-factor"}, "a_flag_of_before": {"temporary-password", "a", "--keep-keys"},
		"a_flag_without_value": {"create-key", "--label"}, "a_secret_in_a_flag": {"temporary-password", "a", "--password=hunter2"},
		"no_address": {"set-address"}, "two_addresses": {"set-address", "https://a.example", "https://b.example"},
		"an_empty_argument": {"reset-reach", ""}, "a_mark_as_proxy": {"set-address", "https://a.example", "--proxy", "--"},
		"a_proxy_without_value": {"set-address", "https://a.example", "--proxy"}, "an_empty_proxy": {"set-address", "https://a.example", "--proxy="},
		"two_proxies": {"set-address", "https://a.example", "--proxy=192.0.2.1", "--proxy=192.0.2.2"}, "a_proxy_alone": {"set-address", "--proxy", "192.0.2.1"},
		"a_proxy_of_another": {"reset-reach", "--proxy", "192.0.2.1"}, "a_reset_for_somebody": {"reset-reach", "a"},
		"nobody_behind_the_mark": {"temporary-password", "--"}, "an_unknown_flag": {"create-key", "--rights", "view"},
	} {
		var stdout, stderr bytes.Buffer
		code := accessadmin.Run(t.Context(), accessadmin.Command{Program: "app", Socket: "/nowhere/s", Args: args, Stdout: &stdout, Stderr: &stderr})
		if code != 2 || stdout.Len() != 0 || strings.Contains(stderr.String(), "hunter2") || !strings.Contains(stderr.String(), "app admin temporary-password <user>") {
			t.Errorf("%s: %d, %q, %q; want 2 and the commands", name, code, stdout.String(), stderr.String())
		}
	}
	for _, v := range accessadmin.Verbs() {
		if !accessadmin.Has(v.Name) || v.Help == "" {
			t.Errorf("%+v: want a name and a line of help", v)
		}
	}
	if accessadmin.Has("store") {
		t.Error("store is an app's own command")
	}
}

// TestNoServer says that the app does not run.
func TestNoServer(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	code := accessadmin.Run(t.Context(), accessadmin.Command{Program: "app", Socket: filepath.Join(t.TempDir(), "s"), Args: []string{"setup-token"}, Stdout: &stdout, Stderr: &stderr})
	if code != 1 || !strings.Contains(stderr.String(), "is the app running?") {
		t.Errorf("without a server = %d, %q; want 1 and the question", code, stderr.String())
	}
}

// TestOnlyTheCheckedSocket: the same handler on any other listener does
// nothing.
func TestOnlyTheCheckedSocket(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	srv := httptest.NewServer(accessadmin.Handler(accessadmin.Config{Accounts: func() *account.Service { return h.accounts }, Logger: slog.New(slog.DiscardHandler)}))
	defer srv.Close()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+accessadmin.Path, strings.NewReader(`{"verb":"setup-token"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusForbidden || !bytes.Contains(body, []byte("peer_unverified")) || bytes.Contains(body, []byte("secret")) {
		t.Errorf("over TCP = %d %s, %v; want 403", resp.StatusCode, body, err)
	}
}

// TestTheSocketChecksACommand: what the command line refuses, the server
// refuses too, and says so in its log.
func TestTheSocketChecksACommand(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	h.user(t, "alice@home", true)
	for name, body := range map[string]string{
		"no_user": `{"verb":"temporary-password"}`, "two_commands": `{"verb":"setup-token"}{"verb":"setup-token"}`,
		"a_user_too_many": `{"verb":"setup-token","user":"alice@home"}`, "an_unknown_field": `{"verb":"setup-token","force":true}`,
	} {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://admin"+accessadmin.Path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ownersock.Client(h.socket).Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, resp.StatusCode)
		}
	}
	if !h.logs.contains("code=bad_request") {
		t.Errorf("the log = %s, want the refusals", h.logs)
	}
	if entries, err := h.store.ListLog(t.Context(), account.LogRange{Limit: 5}); err != nil || len(entries) != 0 {
		t.Errorf("the security log = %+v, %v; want nothing done", entries, err)
	}
}

// TestANameLikeAFlag is a login service's name for somebody.
func TestANameLikeAFlag(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	h.user(t, "-alex", false, access.RightView)
	h.secret(t, "temporary-password", "--", "-alex")
	if code, _, say := h.run(t, "relink-oidc", "--", "-alex"); code != 1 || !strings.Contains(say, "app admin temporary-password -- '-alex'") {
		t.Errorf("the advice for it = %d, %q; want a line that works", code, say)
	}
}

// TestAnotherServer: something else that answers on the socket is no success.
func TestAnotherServer(t *testing.T) {
	t.Parallel()
	socket := filepath.Join(t.TempDir(), "admin", "s")
	ln, err := ownersock.Listen(ownersock.Config{Path: socket, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Minute, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})}
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			t.Errorf("Serve: %v", err)
		}
	}()
	defer func() { _ = srv.Close() }()
	var stdout, stderr bytes.Buffer
	if code := accessadmin.Run(t.Context(), accessadmin.Command{Program: "app", Socket: socket, Args: []string{"setup-token"}, Stdout: &stdout, Stderr: &stderr}); code != 1 || stdout.Len() != 0 {
		t.Errorf("an answer of something else = %d, %q, %q; want 1", code, stdout.String(), stderr.String())
	}
}

type logs struct {
	b  bytes.Buffer
	mu sync.Mutex
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *logs) contains(s string) bool { return strings.Contains(l.String(), s) }
