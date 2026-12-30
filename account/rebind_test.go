package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// seedLock stores the record a FailureCap run of failures leaves for
// name's password, reported or not.
func seedLock(t *testing.T, s account.Store, svc *account.Service, name string, unreported bool) account.FailureCount {
	t.Helper()
	rec := account.FailureCount{
		Name: account.FailureName(svc, name), Method: access.MethodPassword,
		Count: account.FailureCap, Locked: true, LockedAt: time.Now().Add(-time.Hour).Truncate(time.Second), Unreported: unreported,
	}
	if err := accesstest.Direct(s).PutAuthFailure(t.Context(), rec); err != nil {
		t.Fatalf("PutAuthFailure: %v", err)
	}
	return rec
}

func kindsOf(l *eventLog) []account.EventKind {
	var kinds []account.EventKind
	for _, ev := range l.all() {
		kinds = append(kinds, ev.Kind)
	}
	return kinds
}

// lockMethod stores a reported lock of name's method.
func lockMethod(t testing.TB, f *sfFixture, name string, m access.Method) {
	t.Helper()
	storeFailure(t, f.mem, f.svc, account.FailureCount{Method: m, Count: account.FailureCap, Locked: true, LockedAt: time.Now().Add(-time.Hour).Truncate(time.Second)}, name)
}

// requireRebound requires name's record of m gone and, from the events after
// before, one method_reenabled of m by actor, ahead of kind.
func requireRebound(t *testing.T, f *sfFixture, before int, name string, m access.Method, kind account.EventKind, actor account.EventActor) {
	t.Helper()
	if rec, found := failureOf(t, f.mem, f.svc, name, m); found {
		t.Errorf("%s record after the binding = %+v, want none", m, rec)
	}
	n := 0
	for _, ev := range f.events.all()[before:] {
		if ev.Kind == kind {
			break
		}
		if ev.Kind == account.EventMethodReenabled && ev.Method == m && ev.Actor == actor {
			n++
		}
	}
	if n != 1 {
		t.Errorf("method_reenabled of %s by %+v before %s: %d, want 1 (events %v)", m, actor, kind, n, kindsOf(f.events))
	}
}

// TestSetPasswordClearsItsLocks: NIST SP 800-63B-4 sec. 3.2.2, an
// authenticator disabled by the failure limit is usable again only once it
// is bound again. A password set or changed is a new binding: its Update
// deletes the password's failure records in both trust contexts and
// journals each lock it ends.
func TestSetPasswordClearsItsLocks(t *testing.T) {
	t.Parallel()
	t.Run("change_from_a_trusted_browser", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		trusted := localClient
		trusted.Device = p.deviceCookie(t, localClient, "alice@home", goodPassword)
		seedLock(t, p.mem, p.svc, "alice@home", false)
		pr, _ := p.signedInVia(t, u, access.MethodPassword)
		before := len(p.events.all())
		if _, err := p.svc.SetPassword(t.Context(), trusted, pr, access.NewSecret(goodPassword), access.NewSecret(newPassword)); err != nil {
			t.Fatalf("SetPassword from a trusted browser = %v", err)
		}
		if rec, found := record(t, p.mem, p.svc, "alice@home"); found {
			t.Errorf("record after the change = %+v, want none", rec)
		}
		evs := p.events.all()[before:]
		actor := account.EventActor{UserID: u.ID, SessionID: pr.SessionID}
		if got := kinds(evs); len(got) < 2 || got[0] != account.EventMethodReenabled || got[1] != account.EventPasswordChanged {
			t.Fatalf("events = %v, want method_reenabled then password_changed", got)
		}
		if ev := evs[0]; ev.UserID != u.ID || ev.Method != access.MethodPassword || ev.Actor != actor {
			t.Errorf("method_reenabled = %+v, want alice's password by %+v", ev, actor)
		}
		if _, err := p.login(t.Context(), clientAt(1), "alice@home", newPassword); err != nil {
			t.Errorf("the new password from a new browser = %v, want a sign-in", err)
		}
	})
	t.Run("unreported_lock", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		p := newPW(t, pwOptions{store: fs, edit: noTick})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		trusted := localClient
		trusted.Device = p.deviceCookie(t, localClient, "alice@home", goodPassword)
		lock := seedLock(t, p.mem, p.svc, "alice@home", true)
		pr, _ := p.signedInVia(t, u, access.MethodPassword)
		fs.resetRecord()
		if _, err := p.svc.SetPassword(t.Context(), trusted, pr, access.NewSecret(goodPassword), access.NewSecret(newPassword)); err != nil {
			t.Fatalf("SetPassword = %v", err)
		}
		var appended []account.EventKind
		updates := map[int]bool{}
		for _, c := range fs.recorded() {
			if c.name == "AppendLog" {
				appended = append(appended, account.EventKind(c.arg))
				updates[c.update] = true
			}
		}
		if want := []account.EventKind{account.EventMethodLocked, account.EventMethodReenabled, account.EventPasswordChanged}; len(appended) < 3 || !slices.Equal(appended[:3], want) || len(updates) != 1 {
			t.Errorf("appends = %v in %d Updates, want %v first, all in one", appended, len(updates), want)
		}
		locked := eventsOf(p.events, account.EventMethodLocked)
		if len(locked) != 1 || locked[0].UserID != u.ID || !locked[0].At.Equal(lock.LockedAt) || locked[0].Actor != (account.EventActor{}) {
			t.Errorf("method_locked = %+v, want alice's lock at %v with no actor", locked, lock.LockedAt)
		}
		n := len(p.events.all())
		sweepFailures(t, p.svc)
		if got := len(p.events.all()); got != n {
			t.Errorf("the next sweep added %d events, want none", got-n)
		}
	})
	t.Run("first_password", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		u := mustUser(t, p.mem, "alice@home", userRights)
		seedLock(t, p.mem, p.svc, "alice@home", false)
		pr, _ := p.signedInVia(t, u, access.MethodPasskey)
		before := len(p.events.all())
		if _, err := p.setPassword(t.Context(), pr, "", newPassword); err != nil {
			t.Fatalf("a first SetPassword = %v", err)
		}
		if rec, found := record(t, p.mem, p.svc, "alice@home"); found {
			t.Errorf("record after the first password = %+v, want none", rec)
		}
		evs := p.events.all()[before:]
		if got := kinds(evs); len(got) < 2 || got[0] != account.EventMethodReenabled || got[1] != account.EventPasswordSet {
			t.Errorf("events = %v, want the lock ended before password_set", got)
		}
		if _, err := p.login(t.Context(), clientAt(1), "alice@home", newPassword); err != nil {
			t.Errorf("the first password from a new browser = %v, want a sign-in", err)
		}
	})
	t.Run("a_failed_write_keeps_the_lock", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		p := newPW(t, pwOptions{store: fs})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		trusted := localClient
		trusted.Device = p.deviceCookie(t, localClient, "alice@home", goodPassword)
		lock := seedLock(t, p.mem, p.svc, "alice@home", false)
		pr, _ := p.signedInVia(t, u, access.MethodPassword)
		before := len(p.events.all())
		fs.failCall("DeleteAuthFailures")
		if _, err := p.svc.SetPassword(t.Context(), trusted, pr, access.NewSecret(goodPassword), access.NewSecret(newPassword)); !errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("SetPassword over a failing clear = %v, want ErrAuthBackend", err)
		}
		if rec, _ := record(t, p.mem, p.svc, "alice@home"); rec != lock {
			t.Errorf("record after the failed change = %+v, want the lock kept", rec)
		}
		if !p.verifies(t, u, goodPassword) {
			t.Error("the failed change replaced the password")
		}
		if got := p.events.all()[before:]; len(got) != 0 {
			t.Errorf("events after the failed change = %v, want none", got)
		}
	})
}

// TestSetCredentialClearsItsLocks: NIST SP 800-63B-4 sec. 3.2.2. The
// password chosen in place of a temporary password is a new binding, so a
// lock set in the other trust context since the issue ends with it.
func TestSetCredentialClearsItsLocks(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	alice, _, ticket := setCredentialTicket(t, f, clientAt(1), access.MethodPassword, access.MethodPasskey)
	lockMethod(t, f, "alice@home", access.MethodPassword)
	before := len(f.events.all())
	out, err := f.svc.SetCredentialPassword(t.Context(), clientAt(1), ticket, access.NewSecret(chosenPassword))
	if err != nil || out.CredentialSet == nil {
		t.Fatalf("SetCredentialPassword = %+v, %v; want the credential set", out, err)
	}
	requireRebound(t, f, before, "alice@home", access.MethodPassword, account.EventPasswordSet, account.EventActor{UserID: alice.ID})
	trusted := clientAt(2)
	trusted.Device = f.knownDevice("alice@home")
	if _, err := completed(f.svc.PasswordLogin(t.Context(), trusted, account.Credentials{Username: "alice@home", Password: access.NewSecret(chosenPassword)})); err != nil {
		t.Errorf("the chosen password from a trusted browser = %v, want a sign-in", err)
	}
}

// TestFinishTOTPClearsItsLocks: NIST SP 800-63B-4 sec. 3.2.2. An
// authenticator app locked for new browsers comes back only by a new
// enrolment, made on a known one, which ends the lock.
func TestFinishTOTPClearsItsLocks(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	pr := f.sessionPrincipal(t, u, time.Now())
	old := enrolTOTP(t, f, pr)
	lockMethod(t, f, "alice@home", access.MethodTOTP)
	trusted := clientAt(1)
	trusted.Device = f.knownDevice("alice@home")
	e, err := f.svc.BeginTOTP(t.Context(), account.Client{}, pr)
	if err != nil {
		t.Fatalf("BeginTOTP = %v", err)
	}
	secret := secretOf(t, e)
	f.nextStep()
	before := len(f.events.all())
	if _, err := f.svc.FinishTOTP(t.Context(), trusted, pr, account.TOTPFinish{Ticket: e.Ticket, Code: codeAt(secret, f.now()), CurrentCode: codeAt(old, f.now())}); err != nil {
		t.Fatalf("FinishTOTP replacing from a trusted browser = %v", err)
	}
	requireRebound(t, f, before, "alice@home", access.MethodTOTP, account.EventTOTPReplaced, account.EventActor{UserID: u.ID, SessionID: pr.SessionID})
}

// TestEnrolmentClearsTOTPLocks: NIST SP 800-63B-4 sec. 3.2.2. The
// authenticator app a pending sign-in enrols is a new binding, which ends
// any lock its method's records hold.
func TestEnrolmentClearsTOTPLocks(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
	u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	lockMethod(t, f, "alice@home", access.MethodTOTP)
	c := clientAt(1)
	c.Device = f.knownDevice("alice@home")
	out, err := f.step1(t.Context(), c, "alice@home", goodPassword)
	ticket := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
	before := len(f.events.all())
	in, _, err := pendingEnrolTOTP(t, f, c, ticket)
	if err != nil {
		t.Fatalf("PendingTOTPFinish = %v", err)
	}
	requireRebound(t, f, before, "alice@home", access.MethodTOTP, account.EventTOTPAdded, account.EventActor{UserID: u.ID, SessionID: in.Session.ID})
}

// TestRegenerateClearsItsLocks: NIST SP 800-63B-4 sec. 3.2.2. A recovery
// code that is locked comes back only as a new code, which ends the lock; one
// the sweep has not reported is journalled as method_locked first.
func TestRegenerateClearsItsLocks(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, u)
	storeRecoveryCode(t, f.mem, u)
	unreported := account.FailureCount{Method: access.MethodRecoveryCode, Count: account.FailureCap, Locked: true, LockedAt: time.Now().Add(-time.Minute).Truncate(time.Second), Unreported: true}
	storeFailure(t, f.mem, f.svc, unreported, "alice@home")
	pr := f.sessionPrincipal(t, u, time.Now())
	before := len(f.events.all())
	if _, err := f.svc.RegenerateRecoveryCode(t.Context(), clientAt(1), pr, account.ProofCode(codeNow(secret))); err != nil {
		t.Fatalf("RegenerateRecoveryCode = %v", err)
	}
	actor := account.EventActor{UserID: u.ID, SessionID: pr.SessionID}
	requireRebound(t, f, before, "alice@home", access.MethodRecoveryCode, account.EventRecoveryCodeReplaced, actor)
	locked := eventsOf(f.events, account.EventMethodLocked)
	if len(locked) != 1 || locked[0].Method != access.MethodRecoveryCode || !locked[0].At.Equal(unreported.LockedAt) {
		t.Errorf("method_locked = %+v, want the unreported lock at %v", locked, unreported.LockedAt)
	}
}
