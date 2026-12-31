package conformance

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// attempt is one one-time proof, spent through either entry point: req
// builds a request (each call a new one with the same body), call makes
// the Go call.
type attempt struct {
	req  func() *http.Request
	call func(ctx context.Context) error
}

// proofCase is a route that spends a one-time proof and the security-log
// entries docs/security-log.md specifies for its one success.
type proofCase struct {
	arrange func(t testing.TB, w *world) attempt
	route   string
	events  []account.EventKind
	// multiUser: the single-owner policy offers no such operation.
	multiUser bool
	// noOwner: the world starts with no account.
	noOwner bool
	// spent is the purpose of the stored one-time token the success
	// consumes, which no longer lists afterwards; empty when none.
	spent access.TokenPurpose
}

const newPassword = "another-correct-horse-battery-10" // gitleaks:allow (test fixture password)

func requireSecondFactor(r *account.Rules) { r.RequireSecondFactor = true }

// ceremonyFinish is the attempt of a passkey finish answering pc with
// credential, through do on the Go side.
func ceremonyFinish(t testing.TB, w *world, route string, pc account.PendingCeremony, credential []byte, c cred, do func(ctx context.Context, id string, body *bytes.Reader) error) attempt {
	t.Helper()
	return attempt{
		req:  func() *http.Request { return w.finish(t, route, pc.ID, credential, c) },
		call: func(ctx context.Context) error { return do(ctx, pc.ID, bytes.NewReader(credential)) },
	}
}

func proofCases() []proofCase {
	return []proofCase{
		{route: "authSetupPassword", noOwner: true, spent: access.PurposeSetup, events: []account.EventKind{account.EventUserCreated, account.EventSignedIn}, arrange: func(t testing.TB, w *world) attempt {
			w.turnOn(func(r *account.Rules) {
				r.SetupTokenRequired = func(context.Context, account.Client) bool { return true }
			})
			token, err := w.svc.IssueSetupToken(t.Context(), account.OutOfBand("conformance"), 0)
			if err != nil {
				t.Fatalf("IssueSetupToken: %v", err)
			}
			return attempt{
				req: func() *http.Request {
					return w.post(t, "authSetupPassword", "", jsonOf(t, accesshttp.SetupPasswordRequest{Token: token.Reveal(), Username: "root@home", Password: password}), cred{})
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.SetupWithPassword(ctx, client(), account.SetupPassword{Token: token, Username: "root@home", Password: masked.NewSecret(password)})
					return err
				},
			}
		}},
		{route: "authLoginCode", events: []account.EventKind{account.EventSignedIn}, arrange: func(t testing.TB, w *world) attempt {
			code := codeNow(w.giveTOTP(t, "root@home"))
			ticket := w.pending(t, "root@home", masked.NewSecret(password))
			return attempt{
				req: func() *http.Request {
					return w.post(t, "authLoginCode", "", jsonOf(t, accesshttp.CodeRequest{Ticket: ticket.Reveal(), Code: code}), cred{})
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.SignInWithCode(ctx, client(), ticket, code)
					return err
				},
			}
		}},
		{route: "authLoginSecondPasskeyFinish", events: []account.EventKind{account.EventSignedIn}, arrange: func(t testing.TB, w *world) attempt {
			dev := w.enrolPasskey(t, "root@home")
			w.turnOn(requireSecondFactor)
			pc, err := w.svc.SecondFactorPasskeyBegin(t.Context(), client(), w.pending(t, "root@home", masked.NewSecret(password)))
			if err != nil {
				t.Fatalf("SecondFactorPasskeyBegin: %v", err)
			}
			return ceremonyFinish(t, w, "authLoginSecondPasskeyFinish", pc, dev.Assert(pc.Options), cred{}, func(ctx context.Context, id string, body *bytes.Reader) error {
				_, err := w.svc.SecondFactorPasskeyFinish(ctx, client(), id, body)
				return err
			})
		}},
		// The recovery-code step writes only its failure count; the code is
		// spent by the enrolment that follows it.
		{route: "authLoginRecoveryCode", arrange: func(t testing.TB, w *world) attempt {
			code := w.enrolTOTP(t, "root@home")
			ticket := w.pending(t, "root@home", masked.NewSecret(password))
			return attempt{
				req: func() *http.Request {
					return w.post(t, "authLoginRecoveryCode", "", jsonOf(t, accesshttp.CodeRequest{Ticket: ticket.Reveal(), Code: code.Reveal()}), cred{})
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.SignInWithRecoveryCode(ctx, client(), ticket, code.Reveal())
					return err
				},
			}
		}},
		{route: "authLoginSetPassword", events: []account.EventKind{account.EventPasswordSet}, arrange: func(t testing.TB, w *world) attempt {
			ticket := w.pending(t, "root@home", w.temporaryPassword(t, "root@home"))
			return attempt{
				req: func() *http.Request {
					return w.post(t, "authLoginSetPassword", "", jsonOf(t, accesshttp.SetPasswordRequest{Ticket: ticket.Reveal(), Password: newPassword}), cred{})
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.SetCredentialPassword(ctx, client(), ticket, masked.NewSecret(newPassword), false)
					return err
				},
			}
		}},
		// An owner's set credential is never a passkey, and the single-owner
		// policy holds no other account.
		{route: "authLoginSetPasskeyFinish", multiUser: true, events: []account.EventKind{account.EventPasskeyAdded}, arrange: func(t testing.TB, w *world) attempt {
			w.createUser(t, "alice@home", userRights, false)
			pc, err := w.svc.SetCredentialPasskeyBegin(t.Context(), client(), w.pending(t, "alice@home", w.temporaryPassword(t, "alice@home")), false)
			if err != nil {
				t.Fatalf("SetCredentialPasskeyBegin: %v", err)
			}
			return ceremonyFinish(t, w, "authLoginSetPasskeyFinish", pc, accesstest.NewPasskeyDevice(t).Register(pc.Options), cred{}, func(ctx context.Context, id string, body *bytes.Reader) error {
				_, err := w.svc.SetCredentialPasskeyFinish(ctx, client(), id, body)
				return err
			})
		}},
		{route: "authPendingTOTPFinish", events: []account.EventKind{account.EventTOTPAdded, account.EventRecoveryCodeIssued, account.EventSignedIn}, arrange: func(t testing.TB, w *world) attempt {
			cl, ticket := w.enrolling(t, "root@home")
			en, err := w.svc.PendingTOTPBegin(t.Context(), cl, ticket)
			if err != nil {
				t.Fatalf("PendingTOTPBegin: %v", err)
			}
			code := codeNow(secretOf(t, en.Text))
			return attempt{
				req: func() *http.Request {
					return w.withDevice(w.post(t, "authPendingTOTPFinish", "", jsonOf(t, accesshttp.CodeRequest{Ticket: ticket.Reveal(), Code: code}), cred{}), cl)
				},
				call: func(ctx context.Context) error { _, err := w.svc.PendingTOTPFinish(ctx, cl, ticket, code); return err },
			}
		}},
		{route: "authPendingPasskeyFinish", events: []account.EventKind{account.EventPasskeyAdded, account.EventRecoveryCodeIssued, account.EventSignedIn}, arrange: func(t testing.TB, w *world) attempt {
			cl, ticket := w.enrolling(t, "root@home")
			pc, err := w.svc.PendingPasskeyBegin(t.Context(), cl, ticket)
			if err != nil {
				t.Fatalf("PendingPasskeyBegin: %v", err)
			}
			credential := accesstest.NewPasskeyDevice(t).Register(pc.Options)
			return attempt{
				req: func() *http.Request {
					return w.withDevice(w.finish(t, "authPendingPasskeyFinish", pc.ID, credential, cred{}), cl)
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.PendingPasskeyFinish(ctx, cl, pc.ID, bytes.NewReader(credential))
					return err
				},
			}
		}},
		{route: "authLoginPasskeyFinish", events: []account.EventKind{account.EventSignedIn}, arrange: func(t testing.TB, w *world) attempt {
			dev := w.enrolPasskey(t, "root@home")
			pc, err := w.svc.PasskeyLoginBegin(t.Context(), client())
			if err != nil {
				t.Fatalf("PasskeyLoginBegin: %v", err)
			}
			return ceremonyFinish(t, w, "authLoginPasskeyFinish", pc, dev.Assert(pc.Options), cred{}, func(ctx context.Context, id string, body *bytes.Reader) error {
				_, err := w.svc.PasskeyLoginFinish(ctx, client(), id, body)
				return err
			})
		}},
		{route: "authInviteAcceptPassword", multiUser: true, spent: access.PurposeInvite, events: []account.EventKind{account.EventUserCreated, account.EventSignedIn}, arrange: func(t testing.TB, w *world) attempt {
			inv, err := w.svc.CreateInvite(t.Context(), w.principal(t, sessionCred(w.session(t, "root@home", 0))), account.NewUser{Username: "alice@home", Rights: userRights}, 0, account.DeliverLink)
			if err != nil {
				t.Fatalf("CreateInvite: %v", err)
			}
			return attempt{
				req: func() *http.Request {
					return w.post(t, "authInviteAcceptPassword", "", jsonOf(t, accesshttp.InviteAcceptRequest{Token: inv.Plaintext.Reveal(), Password: password}), cred{})
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.AcceptInvitePassword(ctx, client(), account.AcceptInvite{Token: inv.Plaintext, Password: masked.NewSecret(password)})
					return err
				},
			}
		}},
		{route: "authInviteAcceptPasskeyFinish", multiUser: true, spent: access.PurposeInvite, events: []account.EventKind{account.EventUserCreated, account.EventSignedIn}, arrange: func(t testing.TB, w *world) attempt {
			inv, err := w.svc.CreateInvite(t.Context(), w.principal(t, sessionCred(w.session(t, "root@home", 0))), account.NewUser{Username: "alice@home", Rights: userRights}, 0, account.DeliverLink)
			if err != nil {
				t.Fatalf("CreateInvite: %v", err)
			}
			pc, err := w.svc.AcceptInvitePasskeyBegin(t.Context(), client(), inv.Plaintext)
			if err != nil {
				t.Fatalf("AcceptInvitePasskeyBegin: %v", err)
			}
			return ceremonyFinish(t, w, "authInviteAcceptPasskeyFinish", pc, accesstest.NewPasskeyDevice(t).Register(pc.Options), cred{}, func(ctx context.Context, id string, body *bytes.Reader) error {
				_, err := w.svc.AcceptInvitePasskeyFinish(ctx, client(), id, body)
				return err
			})
		}},
		{route: "authRegisterPasskeyFinish", multiUser: true, events: []account.EventKind{account.EventUserCreated, account.EventSignedIn}, arrange: func(t testing.TB, w *world) attempt {
			w.turnOn(func(r *account.Rules) { r.Registration, r.RegistrationRights = account.RegistrationOpen, plainRights })
			pc, err := w.svc.RegisterPasskeyBegin(t.Context(), client(), account.RegistrationPasskey{Username: "carol@home"})
			if err != nil {
				t.Fatalf("RegisterPasskeyBegin: %v", err)
			}
			return ceremonyFinish(t, w, "authRegisterPasskeyFinish", pc, accesstest.NewPasskeyDevice(t).Register(pc.Options), cred{}, func(ctx context.Context, id string, body *bytes.Reader) error {
				_, err := w.svc.RegisterPasskeyFinish(ctx, client(), id, body)
				return err
			})
		}},
		// With the second-factor rule off a passkey is no second factor, so
		// no recovery code is owed.
		{route: "authPasskeyRegisterFinish", events: []account.EventKind{account.EventPasskeyAdded}, arrange: func(t testing.TB, w *world) attempt {
			c := sessionCred(w.session(t, "root@home", 0))
			p := w.principal(t, c)
			pc, err := w.svc.PasskeyRegisterBegin(t.Context(), client(), p, account.SecondFactorProof{})
			if err != nil {
				t.Fatalf("PasskeyRegisterBegin: %v", err)
			}
			return ceremonyFinish(t, w, "authPasskeyRegisterFinish", pc, accesstest.NewPasskeyDevice(t).Register(pc.Options), c, func(ctx context.Context, id string, body *bytes.Reader) error {
				_, err := w.svc.PasskeyRegisterFinish(ctx, p, id, body)
				return err
			})
		}},
		{route: "authAddressFinish", events: []account.EventKind{account.EventAddressConfirmed}, arrange: func(t testing.TB, w *world) attempt {
			c := sessionCred(w.session(t, "root@home", 0))
			p := w.principal(t, c)
			w.turnOn(func(r *account.Rules) { r.Mail = true })
			if _, err := w.svc.BeginAddress(t.Context(), client(), p, "root@home"); err != nil {
				t.Fatalf("BeginAddress: %v", err)
			}
			digits := (<-w.letters).Secret.Reveal()
			return attempt{
				req: func() *http.Request {
					return w.post(t, "authAddressFinish", "", jsonOf(t, accesshttp.AddressCodeRequest{Code: digits}), c)
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.FinishAddress(ctx, client(), p, digits)
					return err
				},
			}
		}},
		{route: "authStepUpPasskeyFinish", events: []account.EventKind{account.EventSteppedUp}, arrange: func(t testing.TB, w *world) attempt {
			dev := w.enrolPasskey(t, "root@home")
			c := sessionCred(w.session(t, "root@home", 0))
			p := w.principal(t, c)
			pc, err := w.svc.StepUpPasskeyBegin(t.Context(), client(), p)
			if err != nil {
				t.Fatalf("StepUpPasskeyBegin: %v", err)
			}
			return ceremonyFinish(t, w, "authStepUpPasskeyFinish", pc, dev.Assert(pc.Options), c, func(ctx context.Context, id string, body *bytes.Reader) error {
				_, err := w.svc.StepUpPasskeyFinish(ctx, client(), p, id, body)
				return err
			})
		}},
		{route: "authStepUpCode", events: []account.EventKind{account.EventSteppedUp}, arrange: func(t testing.TB, w *world) attempt {
			code := codeNow(w.giveTOTP(t, "root@home"))
			c := sessionCred(w.session(t, "root@home", 0))
			p := w.principal(t, c)
			return attempt{
				req: func() *http.Request {
					return w.post(t, "authStepUpCode", "", jsonOf(t, accesshttp.StepUpCodeRequest{Code: code}), c)
				},
				call: func(ctx context.Context) error { _, err := w.svc.StepUpCode(ctx, client(), p, code); return err },
			}
		}},
		// A change spends the current password it verified and the session it
		// rotates, so a resend of the same body is refused.
		{route: "authPasswordSet", events: []account.EventKind{account.EventPasswordChanged}, arrange: func(t testing.TB, w *world) attempt {
			c := sessionCred(w.session(t, "root@home", 0))
			p := w.principal(t, c)
			return attempt{
				req: func() *http.Request {
					return w.post(t, "authPasswordSet", "", jsonOf(t, accesshttp.PasswordChangeRequest{CurrentPassword: password, Password: newPassword}), c)
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.SetPassword(ctx, client(), p, account.PasswordChange{Current: masked.NewSecret(password), Password: masked.NewSecret(newPassword)})
					return err
				},
			}
		}},
		// The proof is a TOTP step or a passkey ceremony, each spent once
		// (RFC 6238 sec. 5.2), so a resend issues no second code.
		{route: "authRecoveryCodeRegenerate", events: []account.EventKind{account.EventRecoveryCodeReplaced}, arrange: func(t testing.TB, w *world) attempt {
			code := codeNow(w.giveTOTP(t, "root@home"))
			held := access.RecoveryCode{UserID: w.user(t, "root@home").ID, Hash: access.NewHash(access.HexSHA256("held")), CreatedAt: time.Now().Add(-time.Minute)}
			if err := w.mem.SetRecoveryCode(t.Context(), held); err != nil {
				t.Fatalf("SetRecoveryCode: %v", err)
			}
			c := sessionCred(w.session(t, "root@home", 0))
			p := w.principal(t, c)
			return attempt{
				req: func() *http.Request {
					return w.post(t, "authRecoveryCodeRegenerate", "", jsonOf(t, accesshttp.SecondFactorProof{Code: code}), c)
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.RegenerateRecoveryCode(ctx, client(), p, account.ProofCode(code))
					return err
				},
			}
		}},
		{route: "authTOTPFinish", events: []account.EventKind{account.EventTOTPAdded, account.EventRecoveryCodeIssued}, arrange: func(t testing.TB, w *world) attempt {
			c := sessionCred(w.session(t, "root@home", 0))
			p := w.principal(t, c)
			en, err := w.svc.BeginTOTP(t.Context(), account.Client{}, p)
			if err != nil {
				t.Fatalf("BeginTOTP: %v", err)
			}
			code := codeNow(secretOf(t, en.Text))
			return attempt{
				req: func() *http.Request {
					return w.post(t, "authTOTPFinish", "", jsonOf(t, accesshttp.TOTPFinishRequest{Ticket: en.Ticket.Reveal(), Code: code}), c)
				},
				call: func(ctx context.Context) error {
					_, err := w.svc.FinishTOTP(ctx, client(), p, account.TOTPFinish{Ticket: en.Ticket, Code: code})
					return err
				},
			}
		}},
	}
}

// race runs try twice at once and reports how many succeeded.
func race(try func() bool) int {
	start := make(chan struct{})
	var wg sync.WaitGroup
	ok := make([]bool, 2)
	for i := range ok {
		wg.Go(func() {
			<-start
			ok[i] = try()
		})
	}
	close(start)
	wg.Wait()
	n := 0
	for _, v := range ok {
		if v {
			n++
		}
	}
	return n
}

// TestOneTimeProofSpentOnce sends every route whose resend class is
// single_use twice at once, through the Go call and through the mounted
// handler, under each policy that offers it: exactly one succeeds (NIST SP
// 800-63B sec. 3.2.2 and sec. 3.1.4.1, a one-time secret is accepted once;
// WebAuthn Level 3 sec. 13.4.3, a challenge is used once), the security log
// holds exactly the entries docs/security-log.md lists for that one, and a
// stored token it consumed is gone.
func TestOneTimeProofSpentOnce(t *testing.T) {
	t.Parallel()
	cases := append(proofCases(), oidcProofCases()...)
	t.Run("covers_every_single_use_route", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, policies[1], options{owner: true})
		var want, got []string
		for _, rt := range w.h.Routes() {
			if rt.Resend == accesshttp.ResendSingleUse {
				want = append(want, rt.Name)
			}
		}
		for _, c := range cases {
			got = append(got, c.route)
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("cases cover %v, the single_use routes are %v", got, want)
		}
	})
	for _, pol := range policies {
		for _, c := range cases {
			if c.multiUser && pol.make.SingleUser() {
				continue
			}
			for _, via := range []string{"go", "http"} {
				t.Run(pol.name+"/"+c.route+"/"+via, func(t *testing.T) {
					t.Parallel()
					w := newWorld(t, pol, options{owner: !c.noOwner})
					a := c.arrange(t, w)
					before := len(w.logKinds(t))
					var wins int
					if via == "go" {
						wins = race(func() bool { return a.call(t.Context()) == nil })
					} else {
						reqs := []*http.Request{a.req(), a.req()}
						var next sync.Mutex
						wins = race(func() bool {
							next.Lock()
							r := reqs[0]
							reqs = reqs[1:]
							next.Unlock()
							resp, err := w.client.Do(r)
							if err != nil {
								return false
							}
							_ = resp.Body.Close()
							return resp.StatusCode < 300
						})
					}
					if wins != 1 {
						t.Errorf("%d of two concurrent sends succeeded, want exactly one", wins)
					}
					if got := sortedKinds(w.logKinds(t)[before:]); !slices.Equal(got, sortedKinds(c.events)) {
						t.Errorf("security log appended %v, want %v", got, c.events)
					}
					if c.spent != "" {
						left, err := w.mem.LiveOneTimeTokens(t.Context(), []access.TokenPurpose{c.spent}, time.Now())
						if err != nil || len(left) != 0 {
							t.Errorf("%d %s tokens still stored after the success (%v), want it spent", len(left), c.spent, err)
						}
					}
				})
			}
		}
	}
}
