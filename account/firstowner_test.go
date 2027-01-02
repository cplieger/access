package account_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
)

// fakeOwner is a FirstOwner that records each setup it joins and writes an
// invite through its tx, then answers refuse.
type fakeOwner struct {
	refuse error
	codes  []errcode.Code
	mu     sync.Mutex
	calls  []account.FirstSetup
	wrote  access.Hash // the last invite's
}

func (o *fakeOwner) OwnerCodes() []errcode.Code { return o.codes }

func (o *fakeOwner) Save(ctx context.Context, tx account.Tx, first account.FirstSetup) error {
	if u, found, err := tx.UserByID(ctx, first.Owner.ID); err != nil || !found || !u.Owner {
		return fmt.Errorf("the owner is not in the write yet: %v, %w", found, err)
	}
	_, rec := access.NewOneTimeToken(access.PurposeInvite, time.Hour, time.Now())
	if err := tx.CreateOneTimeToken(ctx, rec); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls, o.wrote = append(o.calls, first), rec.Hash
	return o.refuse
}

func (o *fakeOwner) recorded() []account.FirstSetup {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.calls)
}

var lifecycleCodes = []errcode.Code{"setup_busy", "setup_choice_invalid"}

func ownerFixture(t *testing.T, o *fakeOwner, r account.Rules) *sfFixture {
	t.Helper()
	return newSF(t, r, pwOptions{edit: func(c *account.Config) { c.FirstOwner = o }})
}

// TestFirstOwnerSavesWithTheOwner checks the first setup's hook: it runs in the
// write that creates the owner, with the owner as stored, the request's client
// and its choice, so what it writes is there with the owner, and with a refusal
// neither is. The standard's rule 5.3: a refused setup leaves its token.
func TestFirstOwnerSavesWithTheOwner(t *testing.T) {
	t.Parallel()
	choice := []byte(`{"address":"https://notes.example.com"}`)
	busy := &access.Error{Code: "setup_busy", Status: 409, Detail: "Setup is busy."}
	from := localClient
	from.Host = "notes.example.com"
	t.Run("direct", func(t *testing.T) {
		t.Parallel()
		o := &fakeOwner{codes: lifecycleCodes}
		f := ownerFixture(t, o, noSetupToken())
		in := setupIn("owner@home")
		in.Choice = choice
		out, err := f.svc.SetupWithPassword(t.Context(), from, in)
		if err != nil || out.SignedIn.User == nil {
			t.Fatalf("SetupWithPassword = %+v, %v; want a session", out, err)
		}
		calls := o.recorded()
		if len(calls) != 1 || calls[0].Owner.ID != out.SignedIn.User.ID || string(calls[0].Choice) != string(choice) || calls[0].Client.Host != from.Host {
			t.Fatalf("the hook joined %+v, want one setup of the owner, from %s, with the request's choice", calls, from.Host)
		}
		if !tokenLive(t, f.mem, o.wrote) {
			t.Error("what the hook wrote is not there with the owner")
		}
		if _, err := f.svc.SetupWithPassword(t.Context(), from, setupIn("second@home")); !errors.Is(err, account.ErrSetupComplete) || len(o.recorded()) != 1 {
			t.Errorf("a second setup = %v, the hook joined %d; want ErrSetupComplete and one", err, len(o.recorded()))
		}
	})
	t.Run("no_choice_is_nil", func(t *testing.T) {
		t.Parallel()
		o := &fakeOwner{codes: lifecycleCodes}
		f := ownerFixture(t, o, noSetupToken())
		if _, err := f.svc.SetupWithPassword(t.Context(), from, setupIn("owner@home")); err != nil {
			t.Fatalf("SetupWithPassword: %v", err)
		}
		if calls := o.recorded(); len(calls) != 1 || calls[0].Choice != nil {
			t.Errorf("the hook joined %+v, want one setup with a nil choice", calls)
		}
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		o := &fakeOwner{codes: lifecycleCodes, refuse: busy}
		f := ownerFixture(t, o, account.Rules{})
		tok := setupToken(t, f.svc)
		in := setupIn("owner@home")
		in.Token, in.Choice = tok, choice
		mark := len(f.events.all())
		logged, err := f.mem.LogHead(t.Context())
		if err != nil {
			t.Fatalf("LogHead: %v", err)
		}
		_, err = f.svc.SetupWithPassword(t.Context(), from, in)
		var oe *account.OwnerError
		if !errors.As(err, &oe) || !errors.Is(err, busy) || strings.Contains(err.Error(), "notes.example.com") {
			t.Fatalf("SetupWithPassword = %v, want an *OwnerError carrying the hook's refusal and no choice", err)
		}
		requireNoUsers(t, f.mem)
		if tokenLive(t, f.mem, o.wrote) || len(f.events.all()) != mark {
			t.Error("a refused setup left what the hook wrote, or an event")
		}
		if now, err := f.mem.LogHead(t.Context()); err != nil || now != logged {
			t.Errorf("a refused setup left the log at %+v, %v; want %+v", now, err, logged)
		}
		if !tokenLive(t, f.mem, access.NewHash(access.HexSHA256(tok.Reveal()))) {
			t.Error("a refused hook spent the setup token")
		}
		o.refuse = nil
		if _, err := f.svc.SetupWithPassword(t.Context(), from, in); err != nil {
			t.Errorf("the same setup once the hook agrees = %v", err)
		}
	})
	// A store's own refusal inside the hook's is the hook's all the same, and no
	// outage.
	t.Run("refused_over_a_store_refusal", func(t *testing.T) {
		t.Parallel()
		o := &fakeOwner{codes: lifecycleCodes, refuse: fmt.Errorf("%w: %w", busy, account.ErrNotFound)}
		f := ownerFixture(t, o, noSetupToken())
		_, err := f.svc.SetupWithPassword(t.Context(), from, setupIn("owner@home"))
		if _, ok := errors.AsType[*account.OwnerError](err); !ok || !errors.Is(err, busy) || errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("SetupWithPassword = %v, want the hook's refusal alone", err)
		}
		requireNoUsers(t, f.mem)
	})
	t.Run("draft", func(t *testing.T) {
		t.Parallel()
		o := &fakeOwner{codes: lifecycleCodes}
		f := ownerFixture(t, o, ruleOn)
		in := setupIn("owner@home")
		in.Choice = choice
		ticket := setupDraft(t, f, localClient, in, access.MethodTOTP, access.MethodPasskey)
		if n := len(o.recorded()); n != 0 {
			t.Fatalf("the hook ran %d times at the draft, want 0", n)
		}
		o.refuse = fmt.Errorf("%w: %w", busy, access.ErrTokenInvalid)
		_, _, err := pendingEnrolTOTP(t, f, localClient, ticket)
		if _, ok := errors.AsType[*account.OwnerError](err); !ok {
			t.Fatalf("PendingTOTPFinish = %v, want an *OwnerError", err)
		}
		requireNoUsers(t, f.mem)
		if _, ok := account.TicketOf(f.svc, ticket); !ok {
			t.Fatal("a hook refusal wrapping access.ErrTokenInvalid ended the draft's ticket, which a hook refusal keeps for a retry")
		}
		o.refuse = nil
		got, _, err := pendingEnrolTOTP(t, f, localClient, ticket)
		if err != nil {
			t.Fatalf("PendingTOTPFinish retried after the hook's refusal = %v, want the owner created", err)
		}
		if calls := o.recorded(); len(calls) != 2 || string(calls[1].Choice) != string(choice) || calls[1].Owner.ID != got.User.ID {
			t.Errorf("the hook joined %+v, want the finish with the draft's choice and the owner", calls)
		}
	})
	t.Run("nobody_else", func(t *testing.T) {
		t.Parallel()
		o := &fakeOwner{codes: lifecycleCodes}
		r := noSetupToken()
		r.Registration, r.RegistrationRights = account.RegistrationOpen, plainRights
		f := ownerFixture(t, o, r)
		mustOwner(t, f.mem, "root@home")
		if _, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("newcomer@home")); err != nil {
			t.Fatalf("RegisterPassword: %v", err)
		}
		if n := len(o.recorded()); n != 0 {
			t.Errorf("the hook joined %d registrations, want none", n)
		}
	})
}

// TestNewRefusesOwnerCodes checks errcode's code grammar on every code
// Config.FirstOwner declares.
func TestNewRefusesOwnerCodes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		codes []errcode.Code
	}{
		{name: "upper", codes: []errcode.Code{"Bad-Code"}},
		{name: "repeat", codes: []errcode.Code{"setup_busy", "setup_busy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{})
			cfg := f.cfg
			cfg.FirstOwner = &fakeOwner{codes: tc.codes}
			if _, err := account.New(t.Context(), cfg); err == nil {
				t.Errorf("New with OwnerCodes %q = nil, want a refusal", tc.codes)
			}
		})
	}
	t.Run("typed_nil", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		cfg := f.cfg
		cfg.FirstOwner = (*fakeOwner)(nil)
		if _, err := account.New(t.Context(), cfg); err == nil {
			t.Error("New with a typed nil FirstOwner = nil, want a refusal")
		}
	})
}

// TestCheckSetupTokenSpendsNothing checks bolttable lifecycle's R10: the
// setup token verifies without being spent, and a failed check counts as an
// attempt against setup's IP limit.
func TestCheckSetupTokenSpendsNothing(t *testing.T) {
	t.Parallel()
	limited := func(c *account.Config) {
		lc := ratelimit.DefaultConfig()
		lc.IP = ratelimit.Rate{Limit: 2, Window: time.Hour}
		l, err := ratelimit.New(t.Context(), lc)
		if err != nil {
			t.Fatalf("ratelimit.New: %v", err)
		}
		t.Cleanup(func() { _ = l.Shutdown(context.Background()) })
		c.Limiter = l
	}
	t.Run("live_twice_then_setup", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{edit: limited})
		tok := setupToken(t, f.svc)
		for i := range 3 {
			if ok, err := f.svc.CheckSetupToken(t.Context(), localClient, tok); !ok || err != nil {
				t.Fatalf("check %d = %t, %v; want true", i, ok, err)
			}
		}
		err := f.mem.Update(t.Context(), func(tx account.Tx) error {
			ok, err := f.svc.CheckSetupTokenTx(t.Context(), tx, localClient, tok)
			if !ok || err != nil {
				t.Errorf("CheckSetupTokenTx = %t, %v; want true", ok, err)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("Update: %v", err)
		}
		in := setupIn("owner@home")
		in.Token = tok
		if _, err := f.svc.SetupWithPassword(t.Context(), localClient, in); err != nil {
			t.Fatalf("setup with the checked token: %v", err)
		}
	})
	t.Run("wrong_counts", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{edit: limited})
		setupToken(t, f.svc)
		wrong := masked.NewSecret("not-the-token")
		for i := range 2 {
			if ok, err := f.svc.CheckSetupToken(t.Context(), localClient, wrong); ok || err != nil {
				t.Fatalf("wrong check %d = %t, %v; want false, nil", i, ok, err)
			}
		}
		if _, err := f.svc.CheckSetupToken(t.Context(), localClient, wrong); !errors.Is(err, ratelimit.ErrRefused) || errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("third wrong check = %v, want the IP limit's refusal", err)
		}
		other := localClient
		other.Peer = netip.MustParseAddr("192.168.1.21")
		if ok, err := f.svc.CheckSetupToken(t.Context(), other, masked.Secret{}); ok || err != nil {
			t.Errorf("empty token = %t, %v; want false, nil", ok, err)
		}
	})
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		at := time.Now()
		f := newFixture(t, options{edit: func(c *account.Config) { c.Now = func() time.Time { return at } }})
		tok := setupToken(t, f.svc)
		at = at.Add(25 * time.Hour)
		if ok, err := f.svc.CheckSetupToken(t.Context(), localClient, tok); ok || err != nil {
			t.Errorf("expired check = %t, %v; want false, nil", ok, err)
		}
	})
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		tok := setupToken(t, f.svc)
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if _, err := f.svc.CheckSetupToken(t.Context(), localClient, tok); !errors.Is(err, account.ErrServiceClosed) {
			t.Errorf("check after Shutdown = %v, want ErrServiceClosed", err)
		}
	})
	t.Run("plain@home", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		plain := localClient
		plain.Secure = false
		if _, err := f.svc.CheckSetupToken(t.Context(), plain, setupToken(t, f.svc)); !errors.Is(err, access.ErrHTTPSRequired) || errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("plain check = %v, want access.ErrHTTPSRequired", err)
		}
	})
}

// TestPersonReader: a signed-in person is named by their user ID, and nobody
// else is named.
func TestPersonReader(t *testing.T) {
	t.Parallel()
	f := newSF(t, noSetupToken(), pwOptions{})
	out, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner@home"))
	if err != nil || out.SignedIn.User == nil {
		t.Fatalf("SetupWithPassword = %+v, %v", out, err)
	}
	p, err := f.authenticate(t.Context(), out.SignedIn.Token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	of := func(p access.Principal, ok bool) func(context.Context) (access.Principal, bool) {
		return func(context.Context) (access.Principal, bool) { return p, ok }
	}
	id, ok := account.PersonReader(of(p, true))(t.Context())
	if want := strconv.FormatInt(out.SignedIn.User.ID, 10); !ok || id != want {
		t.Errorf("PersonReader = %q, %t; want %q", id, ok, want)
	}
	key := f.keyPrincipal(t, out.SignedIn.User, "read")
	for name, src := range map[string]func(context.Context) (access.Principal, bool){
		"key":    of(key, true),
		"bypass": of(f.bypassPrincipal(t), true),
		"none":   of(access.Principal{}, false),
	} {
		if id, ok := account.PersonReader(src)(t.Context()); ok || id != "" {
			t.Errorf("PersonReader over %s = %q, %t; want \"\", false", name, id, ok)
		}
	}
}

// TestAdmitSetup: a call of the first setup needs the live token in every app,
// also where the setup itself needs none, and no such call runs once somebody
// has set the app up. The token stays good for the setup.
func TestAdmitSetup(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{rules: func() account.Rules {
		return account.Rules{SetupTokenRequired: func(context.Context, account.Client) bool { return false }}
	}})
	tok := setupToken(t, f.svc)
	plain := localClient
	plain.Secure = false
	for name, tc := range map[string]struct {
		want  error
		token masked.Secret
		from  account.Client
	}{
		"the_live_one": {nil, tok, localClient},
		"none":         {account.ErrSetupTokenRequired, masked.Secret{}, localClient},
		"another":      {access.ErrTokenInvalid, masked.NewSecret("not-the-token"), localClient},
		"in_clear":     {access.ErrHTTPSRequired, tok, plain},
	} {
		if err := f.svc.AdmitSetup(t.Context(), tc.from, tc.token); !errors.Is(err, tc.want) {
			t.Errorf("%s: AdmitSetup = %v, want %v", name, err, tc.want)
		}
	}
	in := setupIn("owner@home")
	in.Token = tok
	if _, err := f.svc.SetupWithPassword(t.Context(), localClient, in); err != nil {
		t.Fatalf("setup with the token the calls showed: %v", err)
	}
	for _, token := range []masked.Secret{tok, {}} {
		if err := f.svc.AdmitSetup(t.Context(), localClient, token); !errors.Is(err, account.ErrSetupComplete) {
			t.Errorf("AdmitSetup after the setup = %v, want ErrSetupComplete", err)
		}
	}
}
