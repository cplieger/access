package account_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestPasswordTicketRechecksRule: an authenticator the verifier stops
// accepting stops authenticating at once (NIST SP 800-63B-4 §4.5, prompt
// invalidation), so a password's pending sign-in ends once
// Rules.DisablePasswordLogin turns on, whatever second factor finishes it,
// while a temporary password's ticket, the recovery that rule leaves open,
// still finishes.
func TestPasswordTicketRechecksRule(t *testing.T) {
	t.Parallel()
	off := func(f *sfFixture) {
		r := *f.rules.Load()
		r.DisablePasswordLogin = true
		f.set(r)
	}
	t.Run("totp", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		off(f)
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, codeNow(secret)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Fatalf("a code for a password's ticket after password sign-in was turned off = %v, want ErrTokenInvalid", err)
		}
		if live(f, ticket) {
			t.Error("the refused ticket stayed live")
		}
	})
	t.Run("passkey", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		out, err := f.step1(t.Context(), clientAt(1), "alice@home", goodPassword)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
		pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket)
		if err != nil {
			t.Fatalf("SecondFactorPasskeyBegin = %v", err)
		}
		off(f)
		if _, err := f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(dev.Assert(pc.Options))); !errors.Is(err, access.ErrTokenInvalid) {
			t.Fatalf("a passkey for a password's ticket after password sign-in was turned off = %v, want ErrTokenInvalid", err)
		}
		if live(f, ticket) {
			t.Error("the refused ticket stayed live")
		}
	})
	t.Run("temporary_password_recovery", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
		off(f)
		in, err := setPasskey(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t))
		if err != nil || in.User == nil || in.User.ID != alice.ID {
			t.Fatalf("a passkey for a temporary password's ticket after password sign-in was turned off = %+v, %v; want alice signed in", in.User, err)
		}
	})
}

// TestDuplicateStepWaitsForTheFirst: a code accepted once is refused the
// second time (RFC 6238 section 5.2). A duplicate step of the same ticket,
// sent while the first one is signing in, waits for it and then finds the
// ticket ended: it answers access.ErrTokenInvalid and journals no failed
// second factor, since none was sent. Another ticket's step does not wait.
func TestDuplicateStepWaitsForTheFirst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var (
			fired      atomic.Bool
			duplicated = make(chan error, 1)
			meanwhile  func()
		)
		f := newSF(t, account.Rules{}, pwOptions{edit: func(c *account.Config) {
			record := c.OnEvent
			c.OnEvent = func(ev account.Event) {
				record(ev)
				if ev.Kind == account.EventSignedIn && fired.CompareAndSwap(false, true) {
					meanwhile()
				}
			}
		}})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
		bobSecret := sealTOTP(t, f.mem, f.sealer, bob)
		out, err := f.step1(t.Context(), clientAt(2), "bob@home", goodPassword)
		bobTicket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
		code := codeNow(secret)
		meanwhile = func() {
			go func() {
				_, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, code)
				duplicated <- err
			}()
			synctest.Wait()
			select {
			case err := <-duplicated:
				t.Errorf("the duplicate step answered %v before the first one settled, want it waiting", err)
				duplicated <- err
			default:
			}
			if out, err := f.svc.SignInWithCode(t.Context(), clientAt(2), bobTicket, codeNow(bobSecret)); err != nil || out.SignedIn.User == nil {
				t.Errorf("bob's step while alice's ticket is held = %+v, %v; want a sign-in", out, err)
			}
		}
		if out, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, code); err != nil || out.SignedIn.User == nil {
			t.Fatalf("the first step = %+v, %v; want a sign-in", out, err)
		}
		if err := <-duplicated; !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the duplicate step = %v, want access.ErrTokenInvalid: the first one ended the ticket", err)
		}
		if failed := eventsOf(f.events, account.EventSecondFactorFailed); len(failed) != 0 {
			t.Errorf("the steps journalled %d failed second factors, want none", len(failed))
		}
	})
}

// TestCeremonyFinishTakesUnderTheLock: a pending sign-in's passkey finish
// takes its ceremony only once it holds the ticket's step lock, on each
// route that has one (docs/configuration.md, Pending sign-ins). A finish
// whose ceremony a new begin replaced between its peek and its lock answers
// access.ErrCeremonyInvalid with its body unread, and the new ceremony
// finishes. A finish queued behind a held ticket waits; one whose wait ends
// leaves the ceremony to the next.
func TestCeremonyFinishTakesUnderTheLock(t *testing.T) {
	t.Parallel()
	for _, route := range ceremonyRoutes() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()
			t.Run("replaced_between_its_peek_and_its_lock", func(t *testing.T) {
				t.Parallel()
				var onWait atomic.Pointer[func()]
				s := route.open(t, account.Hooks{StepLockWait: func(context.Context) {
					if run := onWait.Swap(nil); run != nil {
						(*run)()
					}
				}})
				old := s.mustBegin(t)
				var renewed account.PendingCeremony
				rebegin := func() { renewed = s.mustBegin(t) }
				onWait.Store(&rebegin)
				if _, err := s.finish(t.Context(), old.ID, unreadBody{t}); !errors.Is(err, access.ErrCeremonyInvalid) {
					t.Errorf("the finish of a ceremony a new begin replaced between its peek and its lock = %v, want ErrCeremonyInvalid", err)
				}
				if done, err := s.finish(t.Context(), renewed.ID, bytes.NewReader(s.respond(renewed))); err != nil || !done {
					t.Errorf("the new ceremony's finish = %t, %v; want the step completed", done, err)
				}
			})
			t.Run("queued_behind_a_held_ticket", func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					s := route.open(t, account.Hooks{})
					pc := s.mustBegin(t)
					body := s.respond(pc)
					release, err := account.HoldTicket(t.Context(), s.svc, s.ticket)
					if err != nil {
						t.Fatalf("HoldTicket = %v", err)
					}
					ctx, cancel := context.WithCancel(t.Context())
					ended, finished := make(chan error, 1), make(chan error, 1)
					go func() {
						_, err := s.finish(ctx, pc.ID, unreadBody{t})
						ended <- err
					}()
					go func() {
						done, err := s.finish(t.Context(), pc.ID, bytes.NewReader(body))
						if err == nil && !done {
							err = errors.New("no completed step")
						}
						finished <- err
					}()
					synctest.Wait()
					if len(ended) > 0 || len(finished) > 0 {
						t.Error("a finish answered while another step held its ticket, want both waiting")
					}
					cancel()
					if err := <-ended; !errors.Is(err, context.Canceled) {
						t.Errorf("a queued finish whose wait was cancelled = %v, want context.Canceled", err)
					}
					release()
					if err := <-finished; err != nil {
						t.Errorf("the finish queued beside it, once the ticket was free = %v, want the step completed", err)
					}
				})
			})
		})
	}
}

// ceremonyRoute is one ticket step a passkey ceremony finishes: open gives
// alice's ticket at that step on a Service with hooks.
type ceremonyRoute struct {
	name string
	open func(t *testing.T, hooks account.Hooks) ceremonyStep
}

// ceremonyStep is a route's ticket and client with its begin, its finish,
// which reports whether the step completed, and dev's response to a
// ceremony. The Service's clock stands still at the ticket's mint until at
// moves it to d after that mint.
type ceremonyStep struct {
	svc     *account.Service
	ticket  access.Secret
	c       account.Client
	begin   func(ctx context.Context, c account.Client, ticket access.Secret) (account.PendingCeremony, error)
	finish  func(ctx context.Context, id string, body io.Reader) (done bool, err error)
	respond func(pc account.PendingCeremony) []byte
	at      func(d time.Duration)
}

// frozen stops f's clock at the present and returns the function that moves
// it to d after that instant.
func frozen(f *sfFixture) func(d time.Duration) {
	start := time.Now()
	f.at.Store(&start)
	return func(d time.Duration) { later(f, start, d) }
}

// mustBegin is s's begin, failing t on a refusal.
func (s *ceremonyStep) mustBegin(t *testing.T) account.PendingCeremony {
	t.Helper()
	pc, err := s.begin(t.Context(), s.c, s.ticket)
	if err != nil {
		t.Fatalf("the begin = %v", err)
	}
	return pc
}

// ceremonyRoutes are the second factor, the enrolment and the
// set-credential step.
func ceremonyRoutes() []ceremonyRoute {
	rule := account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}
	return []ceremonyRoute{
		{"second_factor", func(t *testing.T, hooks account.Hooks) ceremonyStep {
			f := newSF(t, rule, pwOptions{hooks: hooks})
			dev := accesstest.NewPasskeyDevice(t)
			f.enrol(t, passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword), dev)
			at := frozen(f)
			out, err := f.step1(t.Context(), clientAt(1), "alice@home", goodPassword)
			return ceremonyStep{
				at:     at,
				svc:    f.svc,
				ticket: pending(t, out, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket,
				c:      clientAt(1),
				begin:  f.svc.SecondFactorPasskeyBegin,
				finish: func(ctx context.Context, id string, body io.Reader) (bool, error) {
					out, err := f.svc.SecondFactorPasskeyFinish(ctx, clientAt(1), id, body)
					return out.SignedIn.User != nil, err
				},
				respond: func(pc account.PendingCeremony) []byte { return dev.Assert(pc.Options) },
			}
		}},
		{"enrolment", func(t *testing.T, hooks account.Hooks) ceremonyStep {
			f := newSF(t, rule, pwOptions{hooks: hooks})
			passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			known := clientAt(1)
			known.Device = f.knownDevice("alice@home")
			at := frozen(f)
			out, err := f.step1(t.Context(), known, "alice@home", goodPassword)
			dev := accesstest.NewPasskeyDevice(t)
			return ceremonyStep{
				at:     at,
				svc:    f.svc,
				ticket: pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket,
				c:      clientAt(1),
				begin:  f.svc.PendingPasskeyBegin,
				finish: func(ctx context.Context, id string, body io.Reader) (bool, error) {
					out, err := f.svc.PendingPasskeyFinish(ctx, clientAt(1), id, body)
					return out.SignedIn.User != nil, err
				},
				respond: func(pc account.PendingCeremony) []byte { return dev.Register(pc.Options) },
			}
		}},
		{"set_credential", func(t *testing.T, hooks account.Hooks) ceremonyStep {
			f := newSF(t, account.Rules{}, pwOptions{hooks: hooks})
			at := frozen(f)
			_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
			dev := accesstest.NewPasskeyDevice(t)
			return ceremonyStep{
				at:     at,
				svc:    f.svc,
				ticket: ticket,
				c:      localClient,
				begin:  f.svc.SetCredentialPasskeyBegin,
				finish: func(ctx context.Context, id string, body io.Reader) (bool, error) {
					out, err := f.svc.SetCredentialPasskeyFinish(ctx, localClient, id, body)
					return out.User != nil, err
				},
				respond: func(pc account.PendingCeremony) []byte { return dev.Register(pc.Options) },
			}
		}},
	}
}

// TestCeremonyAtAnotherFinish: a ticket's passkey ceremony sent to the
// finish of another step answers access.ErrCeremonyInvalid with its body
// unread, and stays live for its own finish (docs/configuration.md, Pending
// sign-ins).
func TestCeremonyAtAnotherFinish(t *testing.T) {
	t.Parallel()
	for _, route := range ceremonyRoutes() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()
			s := route.open(t, account.Hooks{})
			pc := s.mustBegin(t)
			for name, finish := range ceremonyFinishes(s.svc, s.c) {
				if name == route.name {
					continue
				}
				if err := finish(t.Context(), pc.ID, unreadBody{t}); !errors.Is(err, access.ErrCeremonyInvalid) {
					t.Errorf("the %s finish of a %s ceremony = %v, want ErrCeremonyInvalid", name, route.name, err)
				}
			}
			if done, err := s.finish(t.Context(), pc.ID, bytes.NewReader(s.respond(pc))); err != nil || !done {
				t.Errorf("its own finish after the others = %t, %v; want the step completed", done, err)
			}
		})
	}
}

// ceremonyFinishes are the passkey finishes of the three ticket steps on svc
// from c, by route name.
func ceremonyFinishes(svc *account.Service, c account.Client) map[string]func(ctx context.Context, id string, body io.Reader) error {
	return map[string]func(ctx context.Context, id string, body io.Reader) error{
		"second_factor": func(ctx context.Context, id string, body io.Reader) error {
			_, err := svc.SecondFactorPasskeyFinish(ctx, c, id, body)
			return err
		},
		"enrolment": func(ctx context.Context, id string, body io.Reader) error {
			_, err := svc.PendingPasskeyFinish(ctx, c, id, body)
			return err
		},
		"set_credential": func(ctx context.Context, id string, body io.Reader) error {
			_, err := svc.SetCredentialPasskeyFinish(ctx, c, id, body)
			return err
		},
	}
}

// TestTicketCeremonyEndsWithItsTicket: a passkey ceremony begun six minutes
// into its ticket's ten ends with the ticket, a minute before its own five
// minutes are up. Its finish completes the step a second before the ticket
// ends and, with no sweep run, answers access.ErrCeremonyInvalid after it
// with its body unread (docs/configuration.md, Pending sign-ins).
func TestTicketCeremonyEndsWithItsTicket(t *testing.T) {
	t.Parallel()
	const ticketLife = 10 * time.Minute
	for _, route := range ceremonyRoutes() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()
			t.Run("before_the_ticket_ends", func(t *testing.T) {
				t.Parallel()
				s := route.open(t, account.Hooks{})
				s.at(6 * time.Minute)
				pc := s.mustBegin(t)
				s.at(ticketLife - time.Second)
				if done, err := s.finish(t.Context(), pc.ID, bytes.NewReader(s.respond(pc))); err != nil || !done {
					t.Errorf("the finish a second before the ticket ends = %t, %v; want the step completed", done, err)
				}
			})
			t.Run("after_the_ticket_ends", func(t *testing.T) {
				t.Parallel()
				s := route.open(t, account.Hooks{})
				s.at(6 * time.Minute)
				pc := s.mustBegin(t)
				s.at(ticketLife + 30*time.Second)
				if _, err := s.finish(t.Context(), pc.ID, unreadBody{t}); !errors.Is(err, access.ErrCeremonyInvalid) {
					t.Errorf("the finish after the ticket ended = %v, want ErrCeremonyInvalid", err)
				}
			})
		})
	}
}

// TestEveryStepReachesItsTicketLock: every operation that reads a pending
// sign-in's ticket reaches the wait on that ticket's step lock, and no
// other operation does.
func TestEveryStepReachesItsTicketLock(t *testing.T) {
	t.Parallel()
	for _, op := range operations() {
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			var armed atomic.Bool
			var waits atomic.Int32
			w := newOpWorld(t, worldOptions{empty: op.empty, hooks: account.Hooks{StepLockWait: func(context.Context) {
				if armed.Load() {
					waits.Add(1)
				}
			}}})
			call := op.prep(t, w, w.actorFor(t, op.class))
			armed.Store(true)
			if err := call.run(t.Context()); err != nil {
				t.Fatalf("%s = %v", op.name, err)
			}
			if got := waits.Load() > 0; got != op.step {
				t.Errorf("%s waited on a ticket's step lock: %t, want %t", op.name, got, op.step)
			}
		})
	}
}
