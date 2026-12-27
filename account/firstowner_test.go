package account_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/errcode"
)

// fakeOwner is a FirstOwner recording each call: the choice, the users
// stored when Owner began, and commit's answer. refuse answers in place
// of commit, after runs once commit answered.
type fakeOwner struct {
	store  account.Store
	refuse error
	after  error
	race   func()            // runs before commit
	wrap   func(error) error // when set, what Owner answers for commit's error
	// commitCtx, when set, is the context Owner hands commit, from its own.
	commitCtx func(context.Context) context.Context
	codes     []errcode.Code
	mu        sync.Mutex
	calls     []ownerCall
}

type ownerCall struct {
	commitErr error
	person    string
	choice    []byte
	before    int
}

func (o *fakeOwner) OwnerCodes() []errcode.Code { return o.codes }

func (o *fakeOwner) Owner(ctx context.Context, choice []byte, commit func(context.Context) (string, error)) error {
	n, err := o.store.UserCount(ctx)
	if err != nil {
		return err
	}
	call := ownerCall{choice: choice, before: n}
	defer func() {
		o.mu.Lock()
		o.calls = append(o.calls, call)
		o.mu.Unlock()
	}()
	if o.refuse != nil {
		return o.refuse
	}
	if o.race != nil {
		o.race()
	}
	if o.commitCtx != nil {
		ctx = o.commitCtx(ctx)
	}
	call.person, call.commitErr = commit(ctx)
	switch {
	case call.commitErr != nil && o.wrap != nil:
		return o.wrap(call.commitErr)
	case call.commitErr != nil:
		return call.commitErr
	}
	return o.after
}

func (o *fakeOwner) recorded() []ownerCall {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]ownerCall(nil), o.calls...)
}

var lifecycleCodes = []errcode.Code{"setup_busy", "setup_choice_invalid"}

func ownerFixture(t *testing.T, o *fakeOwner, r account.Rules) *sfFixture {
	t.Helper()
	f := newSF(t, r, pwOptions{edit: func(c *account.Config) { c.FirstOwner = o }})
	o.store = f.mem
	return f
}

// TestFirstOwnerRunsAroundTheOwnerWrite checks bolttable lifecycle's
// FirstOwner contract: Owner runs once every setup check passed, before any
// user exists, with the request's choice, and commit creates the owner and
// answers its decimal user ID; a refusal creates no one.
func TestFirstOwnerRunsAroundTheOwnerWrite(t *testing.T) {
	t.Parallel()
	choice := []byte(`{"name":"backup","mode":"settings_only"}`)
	t.Run("direct", func(t *testing.T) {
		t.Parallel()
		o := &fakeOwner{codes: lifecycleCodes}
		f := ownerFixture(t, o, noSetupToken())
		in := setupIn("owner")
		in.Choice = choice
		out, err := f.svc.SetupWithPassword(t.Context(), localClient, in)
		if err != nil || out.SignedIn.User == nil {
			t.Fatalf("SetupWithPassword = %+v, %v; want a session", out, err)
		}
		calls := o.recorded()
		if len(calls) != 1 {
			t.Fatalf("Owner ran %d times, want 1", len(calls))
		}
		c := calls[0]
		if c.before != 0 || string(c.choice) != string(choice) || c.commitErr != nil {
			t.Errorf("Owner saw %d users and choice %q, commit %v; want 0, the request's choice, nil", c.before, c.choice, c.commitErr)
		}
		if want := strconv.FormatInt(out.SignedIn.User.ID, 10); c.person != want {
			t.Errorf("commit answered %q, want the owner's decimal ID %q", c.person, want)
		}
	})
	t.Run("no_choice_is_nil", func(t *testing.T) {
		t.Parallel()
		o := &fakeOwner{codes: lifecycleCodes}
		f := ownerFixture(t, o, noSetupToken())
		if _, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner")); err != nil {
			t.Fatalf("SetupWithPassword: %v", err)
		}
		if calls := o.recorded(); len(calls) != 1 || calls[0].choice != nil {
			t.Errorf("Owner calls = %+v, want one with a nil choice", calls)
		}
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		busy := &access.Error{Code: "setup_busy", Status: 409, Detail: "Setup is busy."}
		o := &fakeOwner{codes: lifecycleCodes, refuse: busy}
		f := ownerFixture(t, o, account.Rules{})
		tok := setupToken(t, f.svc)
		in := setupIn("owner")
		in.Token = tok
		_, err := f.svc.SetupWithPassword(t.Context(), localClient, in)
		var oe *account.OwnerError
		if !errors.As(err, &oe) || !errors.Is(err, busy) {
			t.Fatalf("SetupWithPassword = %v, want an *OwnerError carrying the hook's refusal", err)
		}
		requireNoUsers(t, f.mem)
		if !tokenLive(t, f.mem, access.NewHash(access.HexSHA256(tok.Reveal()))) {
			t.Error("a refused hook spent the setup token")
		}
	})
	t.Run("refused_after_commit", func(t *testing.T) {
		t.Parallel()
		o := &fakeOwner{codes: lifecycleCodes, after: errors.New("reopen failed")}
		f := ownerFixture(t, o, noSetupToken())
		_, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner"))
		if _, ok := errors.AsType[*account.OwnerError](err); !ok {
			t.Fatalf("SetupWithPassword = %v, want an *OwnerError", err)
		}
		if n, _ := f.mem.UserCount(t.Context()); n != 1 {
			t.Errorf("users = %d, want the owner commit created", n)
		}
	})
	t.Run("commit_refusal_answers_as_setup", func(t *testing.T) {
		t.Parallel()
		o := &fakeOwner{codes: lifecycleCodes}
		f := ownerFixture(t, o, noSetupToken())
		o.race = func() { mustOwner(t, f.mem, "root") }
		_, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner"))
		if !errors.Is(err, account.ErrSetupComplete) {
			t.Errorf("SetupWithPassword with an owner created before commit = %v, want ErrSetupComplete", err)
		}
		if _, ok := errors.AsType[*account.OwnerError](err); ok {
			t.Errorf("SetupWithPassword = %v: commit's own refusal answered as the hook's", err)
		}
	})
	t.Run("commit_refusal_joined_is_the_hooks", func(t *testing.T) {
		t.Parallel()
		cleanup := errors.New("cleanup failed")
		o := &fakeOwner{codes: lifecycleCodes, wrap: func(err error) error { return errors.Join(err, cleanup) }}
		f := ownerFixture(t, o, noSetupToken())
		o.race = func() { mustOwner(t, f.mem, "root") }
		_, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner"))
		if _, ok := errors.AsType[*account.OwnerError](err); !ok || !errors.Is(err, cleanup) || !errors.Is(err, account.ErrSetupComplete) {
			t.Errorf("SetupWithPassword with commit's refusal joined to the hook's error = %v, want an *OwnerError carrying both", err)
		}
	})
	t.Run("refused_draft_keeps_its_ticket", func(t *testing.T) {
		t.Parallel()
		busy := &access.Error{Code: "setup_busy", Status: 409, Detail: "Setup is busy."}
		o := &fakeOwner{codes: lifecycleCodes}
		f := ownerFixture(t, o, ruleOn)
		ticket := setupDraft(t, f, localClient, setupIn("owner"), access.MethodTOTP, access.MethodPasskey)
		o.refuse = fmt.Errorf("%w: %w", busy, access.ErrTokenInvalid)
		_, _, err := pendingEnrolTOTP(t, f, localClient, ticket)
		if _, ok := errors.AsType[*account.OwnerError](err); !ok {
			t.Fatalf("PendingTOTPFinish = %v, want an *OwnerError", err)
		}
		if _, ok := account.TicketOf(f.svc, ticket); !ok {
			t.Fatal("a hook refusal wrapping access.ErrTokenInvalid ended the draft's ticket, which a hook refusal keeps for a retry")
		}
		o.refuse = nil
		if _, _, err := pendingEnrolTOTP(t, f, localClient, ticket); err != nil {
			t.Errorf("PendingTOTPFinish retried after the hook's refusal = %v, want the owner created", err)
		}
	})
	// A hook that committed and then refused leaves the owner, so the
	// draft ends: its retry could only meet ErrSetupComplete.
	t.Run("committed_draft_ends_its_ticket", func(t *testing.T) {
		t.Parallel()
		busy := &access.Error{Code: "setup_busy", Status: 409, Detail: "Setup is busy."}
		o := &fakeOwner{codes: lifecycleCodes, after: busy}
		f := ownerFixture(t, o, ruleOn)
		ticket := setupDraft(t, f, localClient, setupIn("owner"), access.MethodTOTP, access.MethodPasskey)
		_, _, err := pendingEnrolTOTP(t, f, localClient, ticket)
		if _, ok := errors.AsType[*account.OwnerError](err); !ok || !errors.Is(err, busy) {
			t.Fatalf("PendingTOTPFinish = %v, want an *OwnerError carrying the hook's error", err)
		}
		if n, countErr := f.mem.UserCount(t.Context()); countErr != nil || n != 1 {
			t.Fatalf("UserCount = %d, %v, want the committed owner", n, countErr)
		}
		if _, ok := account.TicketOf(f.svc, ticket); ok {
			t.Error("a hook error after a successful commit kept the draft's ticket")
		}
	})
	t.Run("draft_runs_at_enrolment_finish", func(t *testing.T) {
		t.Parallel()
		o := &fakeOwner{codes: lifecycleCodes}
		f := ownerFixture(t, o, ruleOn)
		in := setupIn("owner")
		in.Choice = choice
		ticket := setupDraft(t, f, localClient, in, access.MethodTOTP, access.MethodPasskey)
		if n := len(o.recorded()); n != 0 {
			t.Fatalf("Owner ran %d times at the draft, want 0", n)
		}
		got, _, err := pendingEnrolTOTP(t, f, localClient, ticket)
		if err != nil {
			t.Fatalf("PendingTOTPFinish = %v", err)
		}
		calls := o.recorded()
		if len(calls) != 1 || string(calls[0].choice) != string(choice) || calls[0].person != strconv.FormatInt(got.User.ID, 10) {
			t.Errorf("Owner calls = %+v, want one at the finish with the draft's choice and the owner's ID", calls)
		}
	})
}

// commitMark is the value the context a fakeOwner hands commit carries.
type commitMark struct{}

func TestFirstOwnerWriteRunsUnderCommitsContext(t *testing.T) {
	t.Parallel()
	for _, flow := range []string{"setup", "totp_enrolment", "passkey_enrolment"} {
		t.Run(flow, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			var handed context.Context
			deadline := time.Now().Add(time.Hour)
			o := &fakeOwner{codes: lifecycleCodes, commitCtx: func(ctx context.Context) context.Context {
				var cancel context.CancelFunc
				handed, cancel = context.WithDeadline(context.WithValue(context.WithoutCancel(ctx), commitMark{}, flow), deadline)
				t.Cleanup(cancel)
				return handed
			}}
			r := ruleOn
			if flow == "setup" {
				r = noSetupToken()
			}
			f := newSF(t, r, pwOptions{store: fs, edit: func(c *account.Config) { c.FirstOwner = o }})
			o.store = f.mem
			var err error
			switch flow {
			case "setup":
				fs.resetRecord()
				_, err = f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner"))
			case "totp_enrolment":
				ticket := setupDraft(t, f, localClient, setupIn("owner"), access.MethodTOTP, access.MethodPasskey)
				fs.resetRecord()
				_, _, err = pendingEnrolTOTP(t, f, localClient, ticket)
			default:
				ticket := setupDraft(t, f, localClient, setupIn("owner"), access.MethodTOTP, access.MethodPasskey)
				fs.resetRecord()
				_, err = pendingEnrolPasskey(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t))
			}
			if err != nil {
				t.Fatalf("%s = %v, want the owner created", flow, err)
			}
			calls := fs.recorded()
			write := 0
			for _, c := range calls {
				if c.name == "CreateInitialUser" {
					write = c.update
				}
			}
			if write == 0 {
				t.Fatal("no Update created the owner")
			}
			for _, c := range calls {
				if c.update != write {
					continue
				}
				got, has := c.ctx.Deadline()
				if c.ctx.Value(commitMark{}) != flow || c.ctx.Done() != handed.Done() || !has || !got.Equal(deadline) {
					t.Errorf("the owner write's %s ran under another context than the one Owner handed commit", c.name)
				}
			}
		})
	}
}

// skippingOwner answers nil without running commit.
type skippingOwner struct{}

func (skippingOwner) OwnerCodes() []errcode.Code { return lifecycleCodes }

func (skippingOwner) Owner(context.Context, []byte, func(context.Context) (string, error)) error {
	return nil
}

// TestFirstOwnerSkippingCommit: a hook answering nil with no commit run
// creates no owner and is the hook's broken contract, never a success.
func TestFirstOwnerSkippingCommit(t *testing.T) {
	t.Parallel()
	f := newSF(t, noSetupToken(), pwOptions{edit: func(c *account.Config) { c.FirstOwner = skippingOwner{} }})
	_, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner"))
	if _, ok := errors.AsType[*account.OwnerError](err); !ok {
		t.Fatalf("SetupWithPassword = %v, want an *OwnerError", err)
	}
	requireNoUsers(t, f.mem)
}

// lateOwner keeps commit and answers nil without running it.
type lateOwner struct {
	commit func(context.Context) (string, error)
}

func (*lateOwner) OwnerCodes() []errcode.Code { return lifecycleCodes }

func (o *lateOwner) Owner(_ context.Context, _ []byte, commit func(context.Context) (string, error)) error {
	o.commit = commit
	return nil
}

// TestFirstOwnerLateCommit: a commit run after Owner returned writes
// nothing, since setup has already answered.
func TestFirstOwnerLateCommit(t *testing.T) {
	t.Parallel()
	o := &lateOwner{}
	f := newSF(t, noSetupToken(), pwOptions{edit: func(c *account.Config) { c.FirstOwner = o }})
	if _, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner")); err == nil {
		t.Fatal("SetupWithPassword with commit never run = nil, want an *OwnerError")
	}
	if person, err := o.commit(t.Context()); err == nil {
		t.Errorf("late commit = %q, nil, want a refusal", person)
	}
	requireNoUsers(t, f.mem)
}

// twiceOwner runs commit, then runs it again and answers what the second
// run answered.
type twiceOwner struct{ second error }

func (*twiceOwner) OwnerCodes() []errcode.Code { return lifecycleCodes }

func (o *twiceOwner) secondErr() error { return o.second }

func (o *twiceOwner) Owner(ctx context.Context, _ []byte, commit func(context.Context) (string, error)) error {
	if _, err := commit(ctx); err != nil {
		return err
	}
	_, o.second = commit(ctx)
	return o.second
}

// swallowingOwner runs commit twice and answers nil, dropping the second
// run's refusal.
type swallowingOwner struct{ twiceOwner }

func (o *swallowingOwner) Owner(ctx context.Context, choice []byte, commit func(context.Context) (string, error)) error {
	_ = o.twiceOwner.Owner(ctx, choice, commit)
	return nil
}

// failedTwiceOwner runs commit while arm makes its write fail, runs it
// again, and answers the first run's error unchanged.
type failedTwiceOwner struct {
	arm    func()
	second error
}

func (*failedTwiceOwner) OwnerCodes() []errcode.Code { return lifecycleCodes }

func (o *failedTwiceOwner) Owner(ctx context.Context, _ []byte, commit func(context.Context) (string, error)) error {
	o.arm()
	_, first := commit(ctx)
	_, o.second = commit(ctx)
	return first
}

// TestFirstOwnerCommitTwiceAfterFailedWrite: a hook whose first commit
// failed and that ran commit again broke its contract, also when it then
// answers the first commit's error unchanged; no owner exists.
func TestFirstOwnerCommitTwiceAfterFailedWrite(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	o := &failedTwiceOwner{arm: func() { fs.failWrite(1) }}
	f := newSF(t, noSetupToken(), pwOptions{store: fs, edit: func(c *account.Config) { c.FirstOwner = o }})
	_, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner"))
	if o.second == nil {
		t.Error("the second commit = nil, want a refusal")
	}
	if oe, ok := errors.AsType[*account.OwnerError](err); !ok || !strings.Contains(oe.Error(), "commit twice") {
		t.Errorf("SetupWithPassword = %v, want an *OwnerError naming the second commit", err)
	}
	requireNoUsers(t, f.mem)
}

// TestFirstOwnerCommitTwice: a commit that succeeded stands. The second
// commit is refused and setup answers the hook's broken contract, also
// when the hook drops that refusal, while the owner the first one created
// exists.
func TestFirstOwnerCommitTwice(t *testing.T) {
	t.Parallel()
	for name, o := range map[string]interface {
		account.FirstOwner
		secondErr() error
	}{"answers_the_refusal": &twiceOwner{}, "drops_the_refusal": &swallowingOwner{}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, noSetupToken(), pwOptions{edit: func(c *account.Config) { c.FirstOwner = o }})
			_, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner"))
			if o.secondErr() == nil {
				t.Error("the second commit = nil, want a refusal")
			}
			if oe, ok := errors.AsType[*account.OwnerError](err); !ok || strings.Contains(oe.Error(), "refused the setup") {
				t.Errorf("SetupWithPassword = %v, want an *OwnerError naming the second commit", err)
			}
			if n, countErr := f.mem.UserCount(t.Context()); countErr != nil || n != 1 {
				t.Errorf("UserCount = %d, %v, want the first commit's owner", n, countErr)
			}
		})
	}
}

// concurrentOwner runs commit from two goroutines at once.
type concurrentOwner struct{ errs [2]error }

func (*concurrentOwner) OwnerCodes() []errcode.Code { return lifecycleCodes }

func (o *concurrentOwner) Owner(ctx context.Context, _ []byte, commit func(context.Context) (string, error)) error {
	var wg sync.WaitGroup
	for i := range o.errs {
		wg.Go(func() { _, o.errs[i] = commit(ctx) })
	}
	wg.Wait()
	return errors.Join(o.errs[0], o.errs[1])
}

// TestFirstOwnerCommit_Concurrent: two concurrent commits write once; the
// other answers an error, so setup answers the hook's broken contract and
// one owner exists.
func TestFirstOwnerCommit_Concurrent(t *testing.T) {
	t.Parallel()
	o := &concurrentOwner{}
	f := newSF(t, noSetupToken(), pwOptions{edit: func(c *account.Config) { c.FirstOwner = o }})
	_, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner"))
	if (o.errs[0] == nil) == (o.errs[1] == nil) {
		t.Errorf("commit answers %v, %v, want exactly one nil", o.errs[0], o.errs[1])
	}
	if _, ok := errors.AsType[*account.OwnerError](err); !ok {
		t.Errorf("SetupWithPassword = %v, want an *OwnerError", err)
	}
	if n, countErr := f.mem.UserCount(t.Context()); countErr != nil || n != 1 {
		t.Errorf("UserCount = %d, %v, want 1", n, countErr)
	}
}

// TestNewRefusesOwnerCodes checks errcode's code grammar on every code
// Config.FirstOwner declares.
func TestNewRefusesOwnerCodes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		codes []errcode.Code
	}{
		{name: "none"},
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
		lc.Devices = access.NewEphemeralSealer()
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
		in := setupIn("owner")
		in.Token = tok
		if _, err := f.svc.SetupWithPassword(t.Context(), localClient, in); err != nil {
			t.Fatalf("setup with the checked token: %v", err)
		}
	})
	t.Run("wrong_counts", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{edit: limited})
		setupToken(t, f.svc)
		wrong := access.NewSecret("not-the-token")
		for i := range 2 {
			if ok, err := f.svc.CheckSetupToken(t.Context(), localClient, wrong); ok || err != nil {
				t.Fatalf("wrong check %d = %t, %v; want false, nil", i, ok, err)
			}
		}
		if _, err := f.svc.CheckSetupToken(t.Context(), localClient, wrong); !errors.Is(err, ratelimit.ErrRefused) {
			t.Errorf("third wrong check = %v, want the IP limit's refusal", err)
		}
		other := localClient
		other.Peer = netip.MustParseAddr("192.168.1.21")
		if ok, err := f.svc.CheckSetupToken(t.Context(), other, access.Secret{}); ok || err != nil {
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
	t.Run("plain", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		plain := localClient
		plain.Secure = false
		if _, err := f.svc.CheckSetupToken(t.Context(), plain, setupToken(t, f.svc)); !errors.Is(err, access.ErrHTTPSRequired) {
			t.Errorf("plain check = %v, want access.ErrHTTPSRequired", err)
		}
	})
}

// TestPersonReaderMatchesCommit checks bolttable lifecycle's step 5: the
// person reader over the new owner's session answers commit's encoding.
func TestPersonReaderMatchesCommit(t *testing.T) {
	t.Parallel()
	o := &fakeOwner{codes: lifecycleCodes}
	f := ownerFixture(t, o, noSetupToken())
	out, err := f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner"))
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
	if calls := o.recorded(); !ok || len(calls) != 1 || id != calls[0].person {
		t.Errorf("PersonReader = %q, %t; want commit's %+v", id, ok, calls)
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
