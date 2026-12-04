package account_test

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// owedErrors is the ERROR records naming userID and the fix, a new
// temporary password.
func owedErrors(f *sfFixture, userID int64) []slog.Record {
	var out []slog.Record
	for _, r := range f.logs.Records("") {
		if r.Level != slog.LevelError || !strings.Contains(r.Message, "new temporary password") {
			continue
		}
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "user_id" && a.Value.Int64() == userID {
				out = append(out, r)
			}
			return true
		})
	}
	return out
}

// Store contract rule 10 (account/doc.go): a failed Update is an unknown
// outcome, never done. NIST SP 800-63B-4 §3.1.1.2: a secret with evidence of
// compromise is never accepted again, so a plain temporary password whose
// cancelling write failed is refused from then on, on either transport, and
// the next attempt, the sweep or Shutdown writes the cancellation, durable
// once one commits. A store that accepts no write before the process stops
// leaves the secret to a new issue, the ERROR naming the account.
func TestTemporaryPasswordOwedCancel(t *testing.T) {
	t.Parallel()
	const other = 999 // a user whose live ticket fills the list
	// setup is a plain-HTTP Service whose pending sign-ins are full, so a
	// correct plain entry of alice's temporary password cancels it.
	setup := func(t *testing.T) (*sfFixture, *faultStore, *access.User, string) {
		t.Helper()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{store: fs, posture: access.PosturePerRequest})
		root := mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := issueTemp(t, f, account.OutOfBand("cli"), alice)
		cache := account.PendingOf(f.svc)
		cache.SetMax(account.PurposeSignIn, 1)
		mustPut(t, cache, account.PurposeSignIn, access.User{ID: other, Username: root.Username}, time.Now())
		return f, fs, alice, secret
	}
	owed := func(t *testing.T, svc *account.Service, want ...int64) {
		t.Helper()
		if got := account.OwedCancels(svc); !slices.Equal(got, want) {
			t.Errorf("owed cancellations = %v, want %v", got, want)
		}
	}
	kept := func(t *testing.T, f *sfFixture, u *access.User, want bool) {
		t.Helper()
		if _, found := tempRecord(t, f.mem, u.ID); found != want {
			t.Errorf("%s's temporary password stored = %t, want %t", u.Username, found, want)
		}
	}
	noneUsed := func(t *testing.T, f *sfFixture) {
		t.Helper()
		if evs := usedEvents(f); len(evs) != 0 {
			t.Errorf("temporary_password_used = %+v, want none", evs)
		}
	}
	// owe sends alice's secret over plain HTTP while the cancelling
	// DeleteTemporaryPassword and the settlement after it both fail, so the
	// record stays and its cancellation is owed.
	owe := func(t *testing.T, f *sfFixture, fs *faultStore, alice *access.User, secret string) {
		t.Helper()
		fs.failCalls("DeleteTemporaryPassword", 2)
		out, err := f.step1(t.Context(), plain(localClient), "alice", secret)
		if !errors.Is(err, access.ErrAuthBackend) || out.Pending != nil || out.SignedIn.Session.ID != "" {
			t.Fatalf("a plain entry whose cancellation and settlement fail = %+v, %v; want access.ErrAuthBackend and nothing signed in", out, err)
		}
		owed(t, f.svc, alice.ID)
		kept(t, f, alice, true)
	}
	// exposedOver answers a correct entry on c: refused as exposed, the
	// record cancelled with one temporary_password_used marked plain.
	exposedOver := func(t *testing.T, f *sfFixture, c account.Client, alice *access.User, secret string) {
		t.Helper()
		out, err := f.step1(t.Context(), c, "alice", secret)
		if !errors.Is(err, account.ErrTemporaryPasswordExposed) || out.Pending != nil || out.SignedIn.Session.ID != "" {
			t.Fatalf("a correct entry (secure %t) of a secret whose cancellation is owed = %+v, %v; want ErrTemporaryPasswordExposed and no ticket", c.Secure, out, err)
		}
		kept(t, f, alice, false)
		requireUsed(t, f, alice.ID, true)
		owed(t, f.svc)
		if rec, found := failureOf(t, f.mem, f.svc, "alice", access.MethodPassword, false); found {
			t.Errorf("alice's password failure record after a correct secret = %+v, want none", rec)
		}
	}
	wrongAfter := func(t *testing.T, svc *account.Service, secret string) {
		t.Helper()
		for _, c := range []account.Client{localClient, plain(localClient)} {
			if _, err := svc.PasswordLogin(t.Context(), c, account.Credentials{Username: "alice", Password: access.NewSecret(secret)}); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Errorf("the cancelled secret again (secure %t) = %v, want ErrInvalidCredentials", c.Secure, err)
			}
		}
	}

	// The store rolled the cancellation back and refuses the settlement
	// too: the request answers the store's error and logs one ERROR naming
	// the account and the fix; a correct entry over HTTPS then cancels the
	// secret and never mints a ticket, and after a restart it is a wrong
	// password.
	t.Run("rolled_back", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		owe(t, f, fs, alice, secret)
		if n := len(owedErrors(f, alice.ID)); n != 1 {
			t.Errorf("ERROR records naming user %d and a new temporary password = %d, want 1", alice.ID, n)
		}
		noneUsed(t, f)
		exposedOver(t, f, localClient, alice, secret)
		svc, err := restart(t, f.fixture)
		if err != nil {
			t.Fatalf("restart = %v", err)
		}
		wrongAfter(t, svc, secret)
	})
	// One failed write: the request's own settlement commits and the answer
	// is the one an unfailed request gives, the correct secret's failure
	// count cleared as an unfailed cancellation clears it.
	t.Run("settled_in_request", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		fs.failCalls("DeleteTemporaryPassword", 1)
		if _, err := f.step1(t.Context(), plain(localClient), "alice", secret); !errors.Is(err, account.ErrTemporaryPasswordExposed) {
			t.Fatalf("a plain entry whose first cancellation failed = %v, want ErrTemporaryPasswordExposed", err)
		}
		if rec, found := failureOf(t, f.mem, f.svc, "alice", access.MethodPassword, false); found {
			t.Errorf("alice's password failure record after a correct secret = %+v, want none", rec)
		}
		kept(t, f, alice, false)
		requireUsed(t, f, alice.ID, true)
		owed(t, f.svc)
		if n := len(owedErrors(f, alice.ID)); n != 0 {
			t.Errorf("ERROR records naming the settled account = %d, want 0", n)
		}
		wrongAfter(t, f.svc, secret)
	})
	// The store published the cancellation and then answered an error, and
	// refuses the settlement: the outcome is unknown, so the entry stays
	// owed until a new issue replaces the record, after which the new
	// secret signs in and the old one is a wrong password.
	t.Run("unknown_durability_then_reissue", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		fs.failAfterApplyOn("DeleteTemporaryPassword")
		fs.failCallNth("AppendLog", 2) // the settlement's entry; the published cancellation's is the first
		if _, err := f.step1(t.Context(), plain(localClient), "alice", secret); !errors.Is(err, access.ErrAuthBackend) {
			t.Fatalf("a plain entry whose cancellation is of unknown outcome = %v, want access.ErrAuthBackend", err)
		}
		owed(t, f.svc, alice.ID)
		noneUsed(t, f)
		if n := len(owedErrors(f, alice.ID)); n != 1 {
			t.Errorf("ERROR records naming user %d = %d, want 1", alice.ID, n)
		}
		fresh := issueTemp(t, f, account.OutOfBand("cli"), alice)
		account.PendingOf(f.svc).DropUser(other)
		out, err := f.step1(t.Context(), localClient, "alice", fresh)
		pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
		owed(t, f.svc)
		wrongAfter(t, f.svc, secret)
	})
	// The store published the cancellation and then answered an error, and
	// the request's own settlement commits: it finds the use entry the
	// failed Update stored, so it journals temporary_password_reconciled,
	// the one event delivered, and answers as an unfailed request does.
	t.Run("published_then_failed", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		fs.failAfterApplyOn("DeleteTemporaryPassword")
		if _, err := f.step1(t.Context(), plain(localClient), "alice", secret); !errors.Is(err, account.ErrTemporaryPasswordExposed) {
			t.Fatalf("a plain entry whose cancellation published, then failed = %v, want ErrTemporaryPasswordExposed", err)
		}
		kept(t, f, alice, false)
		noneUsed(t, f)
		if evs := eventsOf(f.events, account.EventTemporaryPasswordReconciled); len(evs) != 1 || evs[0].UserID != alice.ID || !evs[0].Plain {
			t.Errorf("temporary_password_reconciled delivered = %+v, want one for user %d with Plain", evs, alice.ID)
		}
		if n := len(entriesOf(t, f.mem, account.EventTemporaryPasswordUsed, alice.ID)); n != 1 {
			t.Errorf("stored temporary_password_used entries = %d, want the failed Update's 1", n)
		}
		owed(t, f.svc)
		wrongAfter(t, f.svc, secret)
	})
	// A secret refused because its issuer lost its authority is cancelled
	// over plain HTTP too; when that write fails, the secret stays refused
	// even once the issuer regains its authority.
	t.Run("issuer_refused", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{store: fs, posture: access.PosturePerRequest})
		mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		admin := mustUser(t, f.mem, "admin", access.RoleAdmin)
		secret := issueTemp(t, f, account.As(f.sessionPrincipal(t, admin, time.Now())), alice)
		setRole := func(role access.Role) {
			admin.Role = role
			if err := f.mem.UpdateUser(t.Context(), admin); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}
		setRole(access.RoleUser)
		fs.failCalls("DeleteTemporaryPassword", 2)
		if _, err := f.step1(t.Context(), plain(localClient), "alice", secret); !errors.Is(err, access.ErrAuthBackend) {
			t.Fatalf("a plain entry whose issuer-refused cancellation fails = %v, want access.ErrAuthBackend", err)
		}
		owed(t, f.svc, alice.ID)
		setRole(access.RoleAdmin)
		exposedOver(t, f, localClient, alice, secret)
	})
	// An issuer-refused cancellation whose first write failed is settled in
	// the same request, and it answers as the unfailed one does: a wrong
	// password, the attempt still counted.
	t.Run("issuer_refused_settled_in_request", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{store: fs, posture: access.PosturePerRequest})
		mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		admin := mustUser(t, f.mem, "admin", access.RoleAdmin)
		secret := issueTemp(t, f, account.As(f.sessionPrincipal(t, admin, time.Now())), alice)
		admin.Role = access.RoleUser
		if err := f.mem.UpdateUser(t.Context(), admin); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		fs.failCalls("DeleteTemporaryPassword", 1)
		if _, err := f.step1(t.Context(), plain(localClient), "alice", secret); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("a plain entry whose issuer-refused cancellation failed once = %v, want ErrInvalidCredentials", err)
		}
		kept(t, f, alice, false)
		requireUsed(t, f, alice.ID, true)
		owed(t, f.svc)
		if rec, found := failureOf(t, f.mem, f.svc, "alice", access.MethodPassword, false); !found || rec.Count != 1 {
			t.Errorf("alice's password failure record = %+v, %t; want Count 1, as a wrong secret leaves it", rec, found)
		}
	})
	// While the store refuses every cancelling write, a correct entry over
	// HTTPS answers the store's error and redeems nothing, and the entry
	// stays owed.
	t.Run("never_redeems_while_store_down", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		owe(t, f, fs, alice, secret)
		account.PendingOf(f.svc).DropUser(other)
		fs.failCalls("DeleteTemporaryPassword", 1<<20)
		t.Cleanup(func() { fs.failCalls("DeleteTemporaryPassword", 0) })
		before := len(f.events.all())
		out, err := f.step1(t.Context(), localClient, "alice", secret)
		if !errors.Is(err, access.ErrAuthBackend) || out.Pending != nil || out.SignedIn.Session.ID != "" {
			t.Errorf("a correct HTTPS entry while the store refuses = %+v, %v; want access.ErrAuthBackend and nothing redeemed", out, err)
		}
		if n := len(f.events.all()) - before; n != 0 {
			t.Errorf("events while the store refuses = %d, want 0", n)
		}
		if sessions, _ := f.mem.SessionsByUserID(t.Context(), alice.ID); len(sessions) != 0 {
			t.Errorf("alice holds %d sessions, want 0", len(sessions))
		}
		kept(t, f, alice, true)
		owed(t, f.svc, alice.ID)
	})
	// A wrong secret naming the owed account settles first, under the
	// name's lock, then answers as a wrong secret.
	t.Run("wrong_secret_settles", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		owe(t, f, fs, alice, secret)
		if _, err := f.step1(t.Context(), localClient, "alice", "not-the-secret-1"); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("a wrong secret naming the owed account = %v, want ErrInvalidCredentials", err)
		}
		kept(t, f, alice, false)
		requireUsed(t, f, alice.ID, true)
		owed(t, f.svc)
		wrongAfter(t, f.svc, secret)
	})
	// Two failed cancellations of two issued secrets leave one entry,
	// holding the newer: a correct entry of the newer is refused as exposed
	// with the list still full, which only the entry's own hash answers,
	// and the older, which no record holds, is a wrong password.
	t.Run("newer_failure_replaces", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, first := setup(t)
		owe(t, f, fs, alice, first)
		second := issueTemp(t, f, account.OutOfBand("cli"), alice)
		owe(t, f, fs, alice, second)
		exposedOver(t, f, localClient, alice, second)
		wrongAfter(t, f.svc, first)
	})
	// With the store recovered, the next sweep pass settles the entry.
	t.Run("sweep_settles", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		owe(t, f, fs, alice, secret)
		account.SweepOnce(t.Context(), f.svc)
		kept(t, f, alice, false)
		requireUsed(t, f, alice.ID, true)
		owed(t, f.svc)
		wrongAfter(t, f.svc, secret)
	})
	// Shutdown settles every entry before it returns.
	t.Run("shutdown_settles", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		owe(t, f, fs, alice, secret)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if err := f.svc.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown = %v, want nil", err)
		}
		kept(t, f, alice, false)
		requireUsed(t, f, alice.ID, true)
		owed(t, f.svc)
		svc, err := restart(t, f.fixture)
		if err != nil {
			t.Fatalf("restart = %v", err)
		}
		wrongAfter(t, svc, secret)
	})
	// A store that refuses until Shutdown's deadline: Shutdown answers the
	// deadline and logs one more ERROR naming the account.
	t.Run("shutdown_deadline_logs", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		owe(t, f, fs, alice, secret)
		fs.failCalls("DeleteTemporaryPassword", 1<<20)
		t.Cleanup(func() { fs.failCalls("DeleteTemporaryPassword", 0) })
		before := len(owedErrors(f, alice.ID))
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := f.svc.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown while the store refuses = %v, want context.DeadlineExceeded", err)
		}
		if n := len(owedErrors(f, alice.ID)) - before; n != 1 {
			t.Errorf("ERROR records naming user %d at Shutdown = %d, want 1", alice.ID, n)
		}
		kept(t, f, alice, true)
		noneUsed(t, f)
	})
	// Shutdown's deadline ends while a sweep pass still runs: Shutdown
	// answers the deadline and logs one ERROR naming the account still owed.
	t.Run("shutdown_during_sweep_logs", func(t *testing.T) {
		t.Parallel()
		var armed atomic.Bool
		entered, release := make(chan struct{}), make(chan struct{})
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{
			store: fs, posture: access.PosturePerRequest,
			hooks: account.Hooks{FailureSweep: func(context.Context) {
				if armed.CompareAndSwap(true, false) {
					close(entered)
					<-release
				}
			}},
			edit: func(c *account.Config) { c.CleanupInterval = 20 * time.Millisecond },
		})
		root := mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := issueTemp(t, f, account.OutOfBand("cli"), alice)
		cache := account.PendingOf(f.svc)
		cache.SetMax(account.PurposeSignIn, 1)
		mustPut(t, cache, account.PurposeSignIn, access.User{ID: other, Username: root.Username}, time.Now())
		owe(t, f, fs, alice, secret)
		fs.failCalls("DeleteTemporaryPassword", 1<<20)
		t.Cleanup(func() { fs.failCalls("DeleteTemporaryPassword", 0) })
		var once sync.Once
		free := func() { once.Do(func() { close(release) }) }
		t.Cleanup(free)
		armed.Store(true)
		select {
		case <-entered:
		case <-time.After(30 * time.Second):
			t.Fatal("no sweep pass reached its failure-record leg")
		}
		before := len(owedErrors(f, alice.ID))
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if err := f.svc.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown during a sweep pass = %v, want context.DeadlineExceeded", err)
		}
		if n := len(owedErrors(f, alice.ID)) - before; n != 1 {
			t.Errorf("ERROR records naming user %d at Shutdown = %d, want 1", alice.ID, n)
		}
		free()
	})
	// The residual: a process that stops before any write commits forgets
	// the entry, so a restart finds the record live and owes nothing. The
	// ERROR logged at the failure named the account, and the new issue it
	// asks for replaces the record.
	t.Run("no_write_before_stop", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		owe(t, f, fs, alice, secret)
		if n := len(owedErrors(f, alice.ID)); n != 1 {
			t.Fatalf("ERROR records naming user %d before the stop = %d, want 1", alice.ID, n)
		}
		svc, err := restart(t, f.fixture)
		if err != nil {
			t.Fatalf("restart = %v", err)
		}
		owed(t, svc)
		kept(t, f, alice, true)
		if _, err := svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, account.TemporaryPasswordOptions{}); err != nil {
			t.Fatalf("the new issue = %v", err)
		}
		wrongAfter(t, svc, secret)
	})
}

// Store contract rule 10 at the admin link (account/doc.go): under SSOOnly
// a dormant account's temporary password sent over plain HTTP is
// cancelled as a wrong secret; when that write fails, the admin link
// presenting the secret cancels it and links nothing.
func TestTemporaryPasswordOwedCancelAdminLink(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f, _, alice := adminLinkFixture(t, pwOptions{store: fs, posture: access.PosturePerRequest}, nil)
	issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
	fs.failCalls("DeleteTemporaryPassword", 2)
	if _, err := f.step1(t.Context(), plain(localClient), "alice", issued.Password.Reveal()); !errors.Is(err, access.ErrAuthBackend) {
		t.Fatalf("a plain entry of a dormant account's secret whose cancellation fails = %v, want access.ErrAuthBackend", err)
	}
	if got := account.OwedCancels(f.svc); !slices.Equal(got, []int64{alice.ID}) {
		t.Fatalf("owed cancellations = %v, want [%d]", got, alice.ID)
	}
	id := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-sub"}
	cookie := adminLinkCookie(t, f.svc, id, "alice")
	if err := f.adminLink(t, localClient, cookie, "alice", issued.Password.Reveal()); !errors.Is(err, account.ErrTemporaryPasswordExposed) {
		t.Fatalf("the admin link presenting the owed secret = %v, want ErrTemporaryPasswordExposed", err)
	}
	requireUnlinked(t, f, alice)
	if _, found := tempRecord(t, f.mem, alice.ID); found {
		t.Error("the record survived the admin link's cancellation")
	}
	if evs := eventsOf(f.events, account.EventTemporaryPasswordUsed); len(evs) != 1 || evs[0].UserID != alice.ID || !evs[0].Plain {
		t.Errorf("temporary_password_used = %+v, want one for alice marked plain", evs)
	}
	if got := account.OwedCancels(f.svc); len(got) != 0 {
		t.Errorf("owed cancellations after the admin link = %v, want none", got)
	}
	if err := f.adminLink(t, localClient, cookie, "alice", issued.Password.Reveal()); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Errorf("the admin link again = %v, want ErrInvalidCredentials", err)
	}
}

// errorsNaming counts the ERROR records naming userID whose message holds
// text.
func errorsNaming(f *fixture, userID int64, text string) int {
	n := 0
	for _, r := range f.logs.Records("") {
		if r.Level != slog.LevelError || !strings.Contains(r.Message, text) {
			continue
		}
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "user_id" && a.Value.Int64() == userID {
				n++
			}
			return true
		})
	}
	return n
}

// refusedAsExposed is a correct HTTPS entry of name's secret on p while
// its cancellation is owed: refused as exposed, no ticket, the record
// cancelled and nothing left owed.
func refusedAsExposed(t *testing.T, p *pwFixture, u *access.User, secret string) {
	t.Helper()
	out, err := p.step1(t.Context(), localClient, u.Username, secret)
	if !errors.Is(err, account.ErrTemporaryPasswordExposed) || out.Pending != nil || out.SignedIn.Session.ID != "" {
		t.Errorf("a correct HTTPS entry of a secret verified over plain HTTP whose sign-in failed = %+v, %v; want ErrTemporaryPasswordExposed and no ticket", out, err)
	}
	if _, found := tempRecord(t, p.mem, u.ID); found {
		t.Errorf("%s's temporary password survived the HTTPS entry's cancellation", u.Username)
	}
	if got := account.OwedCancels(p.svc); len(got) != 0 {
		t.Errorf("owed cancellations after the HTTPS entry = %v, want none", got)
	}
}

// Store contract rule 10 and NIST SP 800-63B-4 §3.1.1.2: a secret sent over
// an unprotected channel is not reused. A plain step 1 owes the
// cancellation of a temporary password from the comparison that verified
// it, so every exit short of a committed spend or cancellation of that
// secret leaves it refused on either transport.
func TestTemporaryPasswordDebtAtVerification(t *testing.T) {
	t.Parallel()
	const other = 999 // a user whose live ticket fills the list
	for name, tc := range map[string]struct {
		// fault arms the store once the comparison verified, before the
		// success Update; the settlement in the request must fail too.
		fault  func(fs *faultStore, cancel context.CancelFunc)
		full   bool
		panics bool
	}{
		"spend_rolled_back_free_slot": {fault: func(fs *faultStore, _ context.CancelFunc) {
			fs.failCalls("DeleteTemporaryPassword", 2)
		}},
		"burn_rolled_back_full_slot": {full: true, fault: func(fs *faultStore, _ context.CancelFunc) {
			fs.refuseCall("SSOMode", errFault)
			fs.failCalls("DeleteTemporaryPassword", 1)
		}},
		"failure_reset_fails": {fault: func(fs *faultStore, _ context.CancelFunc) {
			fs.failCall("DeleteAuthFailure")
			fs.failCalls("DeleteTemporaryPassword", 1)
		}},
		"store_panics": {panics: true, fault: func(fs *faultStore, _ context.CancelFunc) { fs.panicWrite(1) }},
		"ctx_cancelled": {fault: func(fs *faultStore, cancel context.CancelFunc) {
			fs.honourCtx.Store(true)
			cancel()
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			var arm atomic.Pointer[func()]
			f := newSF(t, account.Rules{}, pwOptions{store: fs, posture: access.PosturePerRequest, hooks: account.Hooks{
				AfterVerify: func(context.Context) {
					if p := arm.Swap(nil); p != nil {
						(*p)()
					}
				},
			}})
			root := mustOwner(t, f.mem, "root")
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			secret := issueTemp(t, f, account.OutOfBand("cli"), alice)
			cache := account.PendingOf(f.svc)
			if tc.full {
				cache.SetMax(account.PurposeSignIn, 1)
				mustPut(t, cache, account.PurposeSignIn, access.User{ID: other, Username: root.Username}, time.Now())
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			fault := func() { tc.fault(fs, cancel) }
			arm.Store(&fault)
			var (
				out      account.LoginResult
				err      error
				panicked any
			)
			func() {
				defer func() { panicked = recover() }()
				out, err = f.step1(ctx, plain(localClient), "alice", secret)
			}()
			switch {
			case tc.panics && panicked != errFault:
				t.Fatalf("a store panic in the success Update reached the caller as %v, want the store's panic", panicked)
			case !tc.panics && panicked != nil:
				t.Fatalf("the plain entry panicked: %v", panicked)
			case !tc.panics && (err == nil || out.Pending != nil || out.SignedIn.Session.ID != ""):
				t.Fatalf("a plain entry whose success Update and settlement fail = %+v, %v; want an error and nothing signed in", out, err)
			}
			fs.failCalls("DeleteTemporaryPassword", 0)
			fs.honourCtx.Store(false)
			if got := account.OwedCancels(f.svc); !slices.Equal(got, []int64{alice.ID}) {
				t.Errorf("owed cancellations after the failed plain entry = %v, want [%d]", got, alice.ID)
			}
			if _, found := tempRecord(t, f.mem, alice.ID); !found {
				t.Fatal("the record went with the failed plain entry")
			}
			cache.DropUser(other)
			refusedAsExposed(t, f.pwFixture, alice, secret)
		})
	}
	// An admin link whose Update fails keeps the cancellation a failed
	// plain step 1 owes: the next admin link presenting the secret is
	// refused as exposed and links nothing.
	t.Run("admin_link_rolled_back", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		var armed atomic.Bool
		f, _, alice := adminLinkFixture(t, pwOptions{store: fs, posture: access.PosturePerRequest, hooks: account.Hooks{
			AfterVerify: func(context.Context) {
				if armed.CompareAndSwap(true, false) {
					fs.refuseCall("SSOMode", errFault)
					fs.failCalls("DeleteTemporaryPassword", 1)
				}
			},
		}}, nil)
		issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		secret := issued.Password.Reveal()
		armed.Store(true)
		if _, err := f.step1(t.Context(), plain(localClient), "alice", secret); !errors.Is(err, access.ErrAuthBackend) {
			t.Fatalf("a plain entry whose success Update and settlement fail = %v, want access.ErrAuthBackend", err)
		}
		id := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-sub"}
		cookie := adminLinkCookie(t, f.svc, id, "alice")
		fs.failCalls("DeleteTemporaryPassword", 2)
		if err := f.adminLink(t, localClient, cookie, "alice", secret); !errors.Is(err, access.ErrAuthBackend) {
			t.Fatalf("an admin link whose Update and settlement fail = %v, want access.ErrAuthBackend", err)
		}
		fs.failCalls("DeleteTemporaryPassword", 0)
		if got := account.OwedCancels(f.svc); !slices.Equal(got, []int64{alice.ID}) {
			t.Errorf("owed cancellations after the failed admin link = %v, want [%d]", got, alice.ID)
		}
		if err := f.adminLink(t, localClient, cookie, "alice", secret); !errors.Is(err, account.ErrTemporaryPasswordExposed) {
			t.Errorf("the admin link presenting the owed secret = %v, want ErrTemporaryPasswordExposed", err)
		}
		requireUnlinked(t, f, alice)
	})
	// guard: under SSOOnly an owner's correct plain entry redeems, and the
	// spend that commits drops what the comparison owed.
	t.Run("owner_sso_only_redeems", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{store: newFaultStore(), posture: access.PosturePerRequest})
		root := mustOwner(t, f.mem, "root")
		secret := issueTemp(t, f, account.OutOfBand("cli"), root)
		setMode(t, f.mem, account.SSOOnly)
		out, err := f.step1(t.Context(), plain(localClient), root.Username, secret)
		if err != nil || out.Pending == nil || out.Pending.Next != account.NextSetCredential {
			t.Fatalf("an owner's correct plain entry under SSOOnly = %+v, %v; want a set_credential ticket", out.Pending, err)
		}
		if got := account.OwedCancels(f.svc); len(got) != 0 {
			t.Errorf("owed cancellations after a committed spend = %v, want none", got)
		}
		requireUsed(t, f, root.ID, true)
	})
}

// entriesOf is the stored entries of kind about userID.
func entriesOf(t *testing.T, s account.Store, kind account.EventKind, userID int64) []account.LogEntry {
	t.Helper()
	var out []account.LogEntry
	for _, e := range logOf(t, s) {
		if e.Event.Kind == kind && e.Event.UserID == userID {
			out = append(out, e)
		}
	}
	return out
}

// OWASP Logging Cheat Sheet, "Event attributes": an entry records when,
// where and by whom its event happened. A plain temporary password's
// cancellation is one temporary_password_used entry carrying the time,
// address and user agent of the request that sent the secret, whichever
// write stores it; a retry after a write that stored it and then answered
// an error appends temporary_password_reconciled, never a second use.
func TestOwedCancelOneAuditEntry(t *testing.T) {
	t.Parallel()
	sentAt := time.Now().Add(time.Minute).Truncate(time.Millisecond) // within the issue's lifetime
	sender := plain(localClient)
	setup := func(t *testing.T) (*sfFixture, *faultStore, *access.User, string) {
		t.Helper()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{store: fs, posture: access.PosturePerRequest})
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := issueTemp(t, f, account.OutOfBand("cli"), alice)
		f.at.Store(&sentAt)
		return f, fs, alice, secret
	}
	fromSender := func(t *testing.T, e *account.LogEntry) {
		t.Helper()
		if e.IP != sender.IP() || e.ActorUserAgent != sender.UserAgent || !e.Event.At.Equal(sentAt) || !e.Event.Plain || e.Operation == "" {
			t.Errorf("%s entry = IP %v, user agent %q, at %v, plain %t, operation %q; want the sending request's %v, %q, %v, plain and an operation ID",
				e.Event.Kind, e.IP, e.ActorUserAgent, e.Event.At, e.Event.Plain, e.Operation, sender.IP(), sender.UserAgent, sentAt)
		}
	}

	// The spend's Update stored the deletion and its use entry, then
	// answered an error: the retry finds that entry by its operation.
	t.Run("published_then_failed", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		fs.failAfterApplyOn("DeleteTemporaryPassword")
		if _, err := f.step1(t.Context(), sender, "alice", secret); !errors.Is(err, access.ErrAuthBackend) {
			t.Fatalf("a plain spend whose Update published, then failed = %v, want access.ErrAuthBackend", err)
		}
		used := entriesOf(t, f.mem, account.EventTemporaryPasswordUsed, alice.ID)
		reconciled := entriesOf(t, f.mem, account.EventTemporaryPasswordReconciled, alice.ID)
		if len(used) != 1 || len(reconciled) != 1 {
			t.Fatalf("stored temporary_password_used, temporary_password_reconciled = %d, %d; want 1, 1", len(used), len(reconciled))
		}
		fromSender(t, &used[0])
		fromSender(t, &reconciled[0])
		if used[0].Operation != reconciled[0].Operation {
			t.Errorf("reconciliation operation = %q, want the use entry's %q", reconciled[0].Operation, used[0].Operation)
		}
		if evs := usedEvents(f); len(evs) != 0 {
			t.Errorf("temporary_password_used delivered = %+v, want none: its Update failed", evs)
		}
		if evs := eventsOf(f.events, account.EventTemporaryPasswordReconciled); len(evs) != 1 || !evs[0].Plain {
			t.Errorf("temporary_password_reconciled delivered = %+v, want one with Plain", evs)
		}
		if got := account.OwedCancels(f.svc); len(got) != 0 {
			t.Errorf("owed cancellations = %v, want none", got)
		}
	})
	// Both writes in the request rolled back, then another write removed
	// the record: a later request from another address settles the debt
	// with the use entry of the request that sent the secret.
	t.Run("settled_from_another_address", func(t *testing.T) {
		t.Parallel()
		f, fs, alice, secret := setup(t)
		fs.failCalls("DeleteTemporaryPassword", 2)
		if _, err := f.step1(t.Context(), sender, "alice", secret); !errors.Is(err, access.ErrAuthBackend) {
			t.Fatalf("a plain spend whose writes roll back = %v, want access.ErrAuthBackend", err)
		}
		if err := f.mem.DeleteTemporaryPassword(t.Context(), alice.ID); err != nil {
			t.Fatalf("DeleteTemporaryPassword: %v", err)
		}
		later := sentAt.Add(time.Minute)
		f.at.Store(&later)
		other := account.Client{Peer: netip.MustParseAddr("10.0.0.9"), Via: access.ViaDirect, Host: "nas.lan:8374", UserAgent: "other-agent"}
		if _, err := f.step1(t.Context(), other, "alice", "wrong-password-123"); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("a wrong password from another address = %v, want ErrInvalidCredentials", err)
		}
		used := entriesOf(t, f.mem, account.EventTemporaryPasswordUsed, alice.ID)
		if len(used) != 1 {
			t.Fatalf("stored temporary_password_used = %d, want 1", len(used))
		}
		fromSender(t, &used[0])
		if n := len(entriesOf(t, f.mem, account.EventTemporaryPasswordReconciled, alice.ID)); n != 0 {
			t.Errorf("stored temporary_password_reconciled = %d, want 0: no use entry was stored", n)
		}
		if got := account.OwedCancels(f.svc); len(got) != 0 {
			t.Errorf("owed cancellations = %v, want none", got)
		}
	})
}

// Store contract rule 10 (account/doc.go): a write that answered an error
// may have been published, and is durable only once a later write commits.
// NIST SP 800-63B-4 §3.1.1.2: a secret with evidence of compromise is never
// accepted again. A settlement that finds nothing to delete commits a
// durable entry before it drops the debt, so a reopen of what the medium
// made durable never finds the exposed secret live.
func TestOwedSettlementDurable(t *testing.T) {
	t.Parallel()
	const other = 999 // a user whose live ticket fills the list
	for name, tc := range map[string]struct {
		// replace makes alice's record unreachable in a write the medium
		// publishes without confirming.
		replace func(t *testing.T, f *sfFixture, fs *faultStore, alice *access.User)
		// kept checks what the durable medium holds of alice.
		kept func(t *testing.T, d account.Store, alice *access.User, exposed access.Hash)
	}{
		"reissue_unconfirmed": {
			replace: func(t *testing.T, f *sfFixture, fs *faultStore, alice *access.User) {
				fs.failAfterApplyOn("SetTemporaryPassword")
				if _, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, account.TemporaryPasswordOptions{}); !errors.Is(err, access.ErrAuthBackend) {
					t.Fatalf("a reissue the store published, then failed = %v, want access.ErrAuthBackend", err)
				}
			},
			kept: func(t *testing.T, d account.Store, alice *access.User, exposed access.Hash) {
				if rec, found := tempRecord(t, d, alice.ID); !found || rec.Hash.Equal(exposed) {
					t.Errorf("durable temporary password found %t, the exposed one %t; want the reissue's", found, found && rec.Hash.Equal(exposed))
				}
			},
		},
		"user_deleted_unconfirmed": {
			replace: func(t *testing.T, _ *sfFixture, fs *faultStore, alice *access.User) {
				fs.failAfterApply()
				if err := fs.Update(t.Context(), func(tx account.Tx) error { return tx.DeleteUser(t.Context(), alice.ID) }); !errors.Is(err, errFault) {
					t.Fatalf("a deletion the store published, then failed = %v, want errFault", err)
				}
			},
			kept: func(t *testing.T, d account.Store, alice *access.User, _ access.Hash) {
				if _, found, err := d.UserByID(t.Context(), alice.ID); err != nil || found {
					t.Errorf("durable UserByID(alice) = %t, %v; want the deletion durable", found, err)
				}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			fs.keepDurable()
			f := newSF(t, account.Rules{}, pwOptions{store: fs, posture: access.PosturePerRequest})
			root := mustOwner(t, fs, "root")
			alice := passwordUser(t, fs, f.hasher, "alice", goodPassword)
			secret := issueTemp(t, f, account.OutOfBand("cli"), alice)
			exposed, _ := tempRecord(t, f.mem, alice.ID)
			cache := account.PendingOf(f.svc)
			cache.SetMax(account.PurposeSignIn, 1)
			mustPut(t, cache, account.PurposeSignIn, access.User{ID: other, Username: root.Username}, time.Now())
			fs.failCalls("DeleteTemporaryPassword", 2)
			if _, err := f.step1(t.Context(), plain(localClient), "alice", secret); !errors.Is(err, access.ErrAuthBackend) {
				t.Fatalf("a plain burn whose writes roll back = %v, want access.ErrAuthBackend", err)
			}
			tc.replace(t, f, fs, alice)
			if err := f.svc.Shutdown(t.Context()); err != nil {
				t.Fatalf("Shutdown = %v, want nil", err)
			}
			if got := account.OwedCancels(f.svc); len(got) != 0 {
				t.Errorf("owed cancellations after Shutdown = %v, want none", got)
			}
			d := fs.durable.Load()
			tc.kept(t, d, alice, exposed.Hash)
			if n := len(entriesOf(t, d, account.EventTemporaryPasswordReconciled, alice.ID)); n != 1 {
				t.Errorf("durable temporary_password_reconciled entries = %d, want 1", n)
			}
			cfg := f.cfg
			cfg.Store, cfg.OnEvent = d, nil
			svc, err := account.New(t.Context(), ownAuthenticator(t, cfg))
			if err != nil {
				t.Fatalf("New over the durable medium = %v", err)
			}
			t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
			for _, c := range []account.Client{localClient, plain(localClient)} {
				out, err := svc.PasswordLogin(t.Context(), c, account.Credentials{Username: "alice", Password: access.NewSecret(secret)})
				if !errors.Is(err, account.ErrInvalidCredentials) || out.Pending != nil {
					t.Errorf("the exposed secret after a reopen (secure %t) = %+v, %v; want ErrInvalidCredentials", c.Secure, out, err)
				}
			}
		})
	}
}
