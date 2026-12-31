package account_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// linkRules is an app with an address and mail.
func linkRules() account.Rules { return account.Rules{Mail: true, HTTPSOrigin: testHTTPSOrigin} }

// post is a Mailer that keeps what it was given.
type post struct {
	refuse  error
	letters []account.Letter
	held    int
	onHold  func() // runs as room is asked for
	mu      sync.Mutex
}

func (p *post) Hold(account.LetterKind) (func(*account.Letter), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.refuse != nil {
		return nil, p.refuse
	}
	if p.onHold != nil {
		p.onHold()
	}
	p.held++
	var once sync.Once
	return func(l *account.Letter) {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.held--
			if l != nil {
				p.letters = append(p.letters, *l)
			}
		})
	}, nil
}

// free fails t while room is held for a letter that never comes.
func (p *post) free(t *testing.T) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.held != 0 {
		t.Errorf("room for %d letters is still held", p.held)
	}
}

// linkWorld is an app that sends mail, with alice, whose address is confirmed and who
// has a password, and an owner beside her.
type linkWorld struct {
	*sfFixture
	post  *post
	alice *access.User
	had   string // the browser owned gave her
	n     int
}

func newLinkWorld(t *testing.T, r account.Rules) *linkWorld {
	t.Helper()
	return newLinkWorldWith(t, r, pwOptions{})
}

func newLinkWorldWith(t *testing.T, r account.Rules, o pwOptions) *linkWorld {
	t.Helper()
	w := &linkWorld{post: &post{}}
	o.edit = func(c *account.Config) { c.Mailer = w.post }
	w.sfFixture = newSF(t, r, o)
	t.Cleanup(func() { w.post.free(t) })
	at := time.Now().Add(time.Second) // after what the helpers date by the real clock
	w.at.Store(&at)
	mustOwner(t, w.mem, "root@home")
	w.alice = w.confirm(t, passwordUser(t, w.mem, w.hasher, "alice@home", goodPassword))
	return w
}

func (w *linkWorld) confirm(t *testing.T, u *access.User) *access.User {
	t.Helper()
	return w.change(t, u, func(u *access.User) { u.ConfirmedAt = w.now() })
}

// change stores u with edit made.
func (w *linkWorld) change(t *testing.T, u *access.User, edit func(*access.User)) *access.User {
	t.Helper()
	now := storedUser(t, w.mem, u.ID)
	edit(now)
	if err := w.mem.UpdateUser(t.Context(), now); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	return now
}

func (w *linkWorld) pass(d time.Duration) {
	at := w.now().Add(d)
	w.at.Store(&at)
}

// asked is every letter that went out for name, asked for from an address of its own.
func (w *linkWorld) asked(t *testing.T, name string) []account.Letter {
	t.Helper()
	w.post.mu.Lock()
	before := len(w.post.letters)
	w.post.mu.Unlock()
	w.n++
	if err := w.svc.ForgotPassword(t.Context(), clientAt(w.n), name); err != nil {
		t.Fatalf("ForgotPassword(%q) = %v, want nil for every name", name, err)
	}
	account.WaitForLinks(w.svc)
	w.post.mu.Lock()
	defer w.post.mu.Unlock()
	return slices.Clone(w.post.letters[before:])
}

// link is the secret of the link alice gets.
func (w *linkWorld) link(t *testing.T) masked.Secret {
	t.Helper()
	got := w.asked(t, "alice@home")
	if len(got) != 1 || got[0].Kind != account.LetterPasswordLink || got[0].Secret.IsZero() {
		t.Fatalf("alice asked and got %+v, want one link", got)
	}
	return got[0].Secret
}

// digits are those of the newest letter that has some.
func (w *linkWorld) digits(t *testing.T) masked.Secret {
	t.Helper()
	letters := w.notes(t)
	for i := range slices.Backward(letters) {
		if letters[i].Kind == account.LetterAddressCode {
			return letters[i].Secret
		}
	}
	t.Fatalf("no digits among %+v", letters)
	return masked.Secret{}
}

func (w *linkWorld) open(t *testing.T, secret masked.Secret, next account.Next, methods ...access.Method) *account.Pending {
	t.Helper()
	out, err := w.svc.OpenLink(t.Context(), localClient, secret)
	p := pending(t, out, err, next, methods...)
	if p.ByLink == nil || p.ByLink.Username != "alice@home" {
		t.Fatalf("the step is by link %+v, want alice's name", p.ByLink)
	}
	return p
}

// owned gives alice what ends with her old password: a session, a known browser, an API
// key and an open invitation. An invitation of somebody else is open beside it.
func (w *linkWorld) owned(t *testing.T) {
	t.Helper()
	w.sessionPrincipal(t, w.alice, w.now())
	knownCookie(t, w.mem, w.alice)
	list, err := w.mem.BrowsersByUserID(t.Context(), w.alice.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("her browsers = %+v, %v; want one", list, err)
	}
	w.had = list[0].ID
	w.keyPrincipal(t, w.alice, access.RightView)
	for name, issuer := range map[string]int64{"newcomer@home": w.alice.ID, "somebody@home": w.giver(t).User.ID} {
		_, rec := access.NewOneTimeToken(access.PurposeInvite, time.Hour, w.now())
		rec.Username, rec.Rights, rec.IssuedByUser = name, userRights, issuer
		if err := w.mem.CreateOneTimeToken(t.Context(), rec); err != nil {
			t.Fatalf("CreateOneTimeToken: %v", err)
		}
	}
}

// left is how many of each alice has.
func (w *linkWorld) left(t *testing.T) map[string]int {
	t.Helper()
	keys, err := w.mem.ListAPIKeysByUserID(t.Context(), w.alice.ID)
	invites, err2 := w.mem.LiveOneTimeTokens(t.Context(), []access.TokenPurpose{access.PurposeInvite}, w.now())
	browsers, err3 := w.mem.BrowsersByUserID(t.Context(), w.alice.ID)
	if err := errors.Join(err, err2, err3); err != nil {
		t.Fatal(err)
	}
	invites = slices.DeleteFunc(invites, func(rec access.OneTimeToken) bool { return rec.IssuedByUser != w.alice.ID })
	return map[string]int{"sessions": len(sessionsOf(t, w.mem, w.alice.ID)), "browsers": len(browsers), "keys": len(keys), "invites": len(invites)}
}

func (w *linkWorld) requireLeft(t *testing.T, when string, sessions, browsers, keys, invites int) {
	t.Helper()
	want := map[string]int{"sessions": sessions, "browsers": browsers, "keys": keys, "invites": invites}
	got := w.left(t)
	for k := range want {
		if got[k] != want[k] {
			t.Errorf("%s alice has %d %s, want %d", when, got[k], k, want[k])
		}
	}
	list, err := w.mem.BrowsersByUserID(t.Context(), w.alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sessions == 0 && slices.ContainsFunc(list, func(b access.Browser) bool { return b.ID == w.had }) {
		t.Errorf("%s her account knows the browser from before still, want only the one she set it on", when)
	}
}

func (w *linkWorld) requireOver(t *testing.T, when string, secret masked.Secret) {
	t.Helper()
	if out, err := w.svc.OpenLink(t.Context(), localClient, secret); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("%s the link = %+v, %v; want ErrTokenInvalid", when, out, err)
	}
}

// TestALinkGivesOneNewPassword follows OWASP's Forgot Password Cheat Sheet: a link by
// mail that works once and for a limited time, nothing changed before the new password
// is there, no session at the end of it, and every old one ended.
func TestALinkGivesOneNewPassword(t *testing.T) {
	t.Parallel()
	for _, keep := range []bool{false, true} {
		t.Run(map[bool]string{false: "ending_the_keys", true: "keeping_the_keys"}[keep], func(t *testing.T) {
			t.Parallel()
			w := newLinkWorld(t, linkRules())
			w.owned(t)
			got := w.asked(t, " Alice@Home ")
			if len(got) != 1 {
				t.Fatalf("%d letters, want one", len(got))
			}
			l := got[0]
			if l.Kind != account.LetterPasswordLink || l.To != "alice@home" || l.Origin != testHTTPSOrigin || !l.Until.Equal(w.now().Add(24*time.Hour)) {
				t.Errorf("the letter = %+v, want a link to alice@home from %s for 24 hours (NIST SP 800-63B-4 sec. 4.2.1.2)", l, testHTTPSOrigin)
			}
			if evs := eventsOf(w.events, account.EventPasswordLinkSent); len(evs) != 1 || evs[0].UserID != w.alice.ID || evs[0].Actor != (account.EventActor{}) {
				t.Errorf("password_link_sent = %+v, want one for alice by nobody known", evs)
			}

			first := w.open(t, l.Secret, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
			if *first.ByLink != (account.ByLink{Username: "alice@home", APIKeys: 1, Invites: 1}) {
				t.Errorf("the step tells %+v, want one API key and one invite", *first.ByLink)
			}
			w.requireLeft(t, "with the link opened", 1, 1, 1, 1)
			in, err := w.login(t.Context(), clientAt(100), "alice@home", goodPassword)
			if err != nil || in.User == nil {
				t.Fatalf("the old password with the link opened = %v, want a sign-in", err)
			}

			ticket := w.open(t, l.Secret, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
			if _, err := w.svc.SetCredentialPassword(t.Context(), localClient, first.Ticket, masked.NewSecret(chosenPassword), keep); !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("the step from before the link was opened again = %v, want ErrTokenInvalid", err)
			}
			out, err := w.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword), keep)
			if err != nil || out.CredentialSet == nil || out.CredentialSet.User.ID != w.alice.ID || out.Pending != nil || !out.SignedIn.Token.IsZero() {
				t.Fatalf("SetCredentialPassword = %+v, %v; want alice's new password and no session", out, err)
			}
			if keep {
				w.requireLeft(t, "afterwards", 0, 1, 1, 1)
			} else {
				w.requireLeft(t, "afterwards", 0, 1, 0, 0)
			}
			if evs := eventsOf(w.events, account.EventPasswordLinkUsed); len(evs) != 1 || evs[0].UserID != w.alice.ID {
				t.Errorf("password_link_used = %+v, want one for alice", evs)
			}
			ended := map[bool]int{false: 1, true: 0}[keep]
			for _, k := range []account.EventKind{account.EventInviteRevoked, account.EventKeyRevoked} {
				if evs := eventsOf(w.events, k); len(evs) != ended {
					t.Errorf("%s = %+v, want %d entries", k, evs, ended)
				}
			}
			if _, err := w.login(t.Context(), clientAt(101), "alice@home", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Errorf("the old password afterwards = %v, want ErrInvalidCredentials", err)
			}
			if _, err := w.login(t.Context(), clientAt(102), "alice@home", chosenPassword); err != nil {
				t.Errorf("the new password = %v, want a sign-in", err)
			}
			w.requireOver(t, "a second time", l.Secret)
		})
	}
}

// TestALinkAsksTheSecondFactorFirst: a mailbox alone changes nothing at an account with
// a second factor (NIST SP 800-63B-4 sec. 4.2.2.2), and what the account holds is told
// only once that factor passed.
func TestALinkAsksTheSecondFactorFirst(t *testing.T) {
	t.Parallel()
	eachRule(t, func(t *testing.T, r account.Rules) {
		r.Mail, r.HTTPSOrigin = true, testHTTPSOrigin
		w := newLinkWorld(t, r)
		secret := sealTOTP(t, w.mem, w.sealer, w.alice)
		w.owned(t)
		p := w.open(t, w.link(t), account.NextSecondFactor, access.MethodTOTP)
		if p.ByLink.APIKeys != 0 || p.ByLink.Invites != 0 {
			t.Errorf("before the second factor the step tells %+v, want no numbers", *p.ByLink)
		}
		if _, err := w.svc.SetCredentialPassword(t.Context(), localClient, p.Ticket, masked.NewSecret(chosenPassword), false); !errors.Is(err, access.ErrTokenInvalid) {
			t.Fatalf("the new password before the second factor = %v, want ErrTokenInvalid", err)
		}
		w.requireLeft(t, "before the second factor", 1, 1, 1, 1)
		out, err := w.svc.SignInWithCode(t.Context(), localClient, p.Ticket, codeAt(secret, w.now()))
		set := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
		if set.ByLink == nil || *set.ByLink != (account.ByLink{Username: "alice@home", APIKeys: 1, Invites: 1}) {
			t.Errorf("after the second factor the step tells %+v, want alice with one API key and one invite", set.ByLink)
		}
		out, err = w.svc.SetCredentialPassword(t.Context(), localClient, set.Ticket, masked.NewSecret(chosenPassword), false)
		if err != nil || out.CredentialSet == nil || !out.SignedIn.Token.IsZero() {
			t.Fatalf("SetCredentialPassword = %+v, %v; want the credential set with no session", out, err)
		}
		w.requireLeft(t, "afterwards", 0, 1, 0, 0)
		if _, found := totpRecord(t, w.mem, w.alice.ID); !found {
			t.Error("the link took the authenticator app, want it kept")
		}
	})
}

// TestALinkUnderTheRuleSetsUpTheSecondFactor: where everybody needs a second factor,
// whoever has none, or passed with a recovery code, sets one up before anything is
// written, and then all of it is, the person's choice about their keys included.
func TestALinkUnderTheRuleSetsUpTheSecondFactor(t *testing.T) {
	t.Parallel()
	for _, recovers := range []bool{false, true} {
		for _, keep := range []bool{false, true} {
			t.Run(map[bool]string{false: "none", true: "recovery_code"}[recovers]+map[bool]string{false: "", true: "_keeping"}[keep], func(t *testing.T) {
				t.Parallel()
				r := linkRules()
				r.RequireSecondFactor = true
				w := newLinkWorld(t, r)
				w.owned(t)
				var ticket masked.Secret
				if recovers {
					sealTOTP(t, w.mem, w.sealer, w.alice)
					storeKnownRecoveryCode(t, w.sfFixture, w.alice)
					p := w.open(t, w.link(t), account.NextSecondFactor, access.MethodTOTP, access.MethodRecoveryCode)
					out, err := w.svc.SignInWithRecoveryCode(t.Context(), localClient, p.Ticket, knownRecoveryCode)
					set := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
					if set.ByLink == nil || set.ByLink.APIKeys != 1 || set.ByLink.Invites != 1 {
						t.Errorf("after the recovery code the step tells %+v, want one API key and one invite", set.ByLink)
					}
					ticket = set.Ticket
				} else {
					ticket = w.open(t, w.link(t), account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
				}
				out, err := w.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword), keep)
				enrol := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
				w.requireLeft(t, "before the second factor is set up", 1, 1, 1, 1)
				if u := storedUser(t, w.mem, w.alice.ID); u.PasswordHash.Key() != w.alice.PasswordHash.Key() {
					t.Error("the old password is gone before the second factor is set up")
				}
				e, err := w.svc.PendingTOTPBegin(t.Context(), localClient, enrol)
				if err != nil {
					t.Fatalf("PendingTOTPBegin = %v", err)
				}
				done, err := w.svc.PendingTOTPFinish(t.Context(), localClient, enrol, codeAt(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text}), w.now()))
				if err != nil || !done.SignedIn.Token.IsZero() || done.CredentialSet == nil || done.CredentialSet.RecoveryCode.IsZero() {
					t.Fatalf("PendingTOTPFinish = %+v, %v; want no session and a recovery code", done, err)
				}
				kept := map[bool]int{false: 0, true: 1}[keep]
				w.requireLeft(t, "afterwards", 0, 1, kept, kept)
				if _, err := w.step1(t.Context(), clientAt(100), "alice@home", chosenPassword); err != nil {
					t.Errorf("the new password = %v, want a step", err)
				}
			})
		}
	}
}

// TestAPasskeyInPlaceOfThePassword: the password a link was asked for does not outlive
// it, whatever takes its place.
func TestAPasskeyInPlaceOfThePassword(t *testing.T) {
	t.Parallel()
	for _, keep := range []bool{false, true} {
		w := newLinkWorld(t, linkRules())
		w.owned(t)
		ticket := w.open(t, w.link(t), account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
		pc, err := w.svc.SetCredentialPasskeyBegin(t.Context(), localClient, ticket, keep)
		if err != nil {
			t.Fatalf("SetCredentialPasskeyBegin = %v", err)
		}
		if _, err := w.svc.SetCredentialPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(accesstest.NewPasskeyDevice(t).Register(pc.Options))); err != nil {
			t.Fatalf("SetCredentialPasskeyFinish = %v", err)
		}
		if u := storedUser(t, w.mem, w.alice.ID); !u.PasswordHash.IsZero() {
			t.Error("the old password is still there beside the passkey")
		}
		kept := map[bool]int{false: 0, true: 1}[keep]
		w.requireLeft(t, "afterwards", 0, 1, kept, kept)
		if evs := eventsOf(w.events, account.EventPasswordRemoved); len(evs) != 1 || evs[0].UserID != w.alice.ID {
			t.Errorf("password_removed = %+v, want one for alice", evs)
		}
	}
}

// TestWhoGetsNoLink: a mail goes only to a confirmed address of somebody who signs in
// here, and one without a link to somebody who has only a passkey. The answer is the
// same for all of them.
func TestWhoGetsNoLink(t *testing.T) {
	t.Parallel()
	linked := access.OIDCIdentity{Issuer: "https://idp.example", Subject: "alice"}
	for name, tc := range map[string]struct {
		rules func(*account.Rules)
		edit  func(t *testing.T, w *linkWorld)
		name  string
		want  account.LetterKind
	}{
		"nobody":         {name: "bob@home"},
		"no_address":     {name: "\x00"},
		"mail_is_off":    {rules: func(r *account.Rules) { r.Mail = false }},
		"no_app_address": {rules: func(r *account.Rules) { r.HTTPSOrigin = "" }},
		"not_confirmed": {edit: func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) { u.ConfirmedAt = time.Time{} })
		}},
		"turned_off": {edit: func(t *testing.T, w *linkWorld) { w.change(t, w.alice, func(u *access.User) { u.Enabled = false }) }},
		"waits_for_approval": {edit: func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) { u.WaitingApproval = true })
		}},
		"nothing_to_sign_in_with": {edit: func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) { u.PasswordHash = access.Hash{} })
		}},
		"managed_elsewhere": {edit: func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) { u.PasswordHash, u.OIDC = access.Hash{}, linked })
		}},
		"single_sign_on_alone": {edit: func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) { u.OIDC = linked })
			if err := w.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
		}},
		"linked_with_a_password": {want: account.LetterPasswordLink, edit: func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) { u.OIDC = linked })
		}},
		"a_passkey_alone": {want: account.LetterNoPassword, edit: func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) { u.PasswordHash = access.Hash{} })
			w.enrol(t, w.alice, accesstest.NewPasskeyDevice(t))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newLinkWorld(t, linkRules())
			if tc.edit != nil {
				tc.edit(t, w)
			}
			if tc.rules != nil {
				r := linkRules()
				tc.rules(&r)
				w.set(r)
			}
			if tc.name == "" {
				tc.name = "alice@home"
			}
			got := w.asked(t, tc.name)
			if tc.want == "" {
				if len(got) != 0 {
					t.Errorf("the letters = %+v, want none", got)
				}
				return
			}
			if len(got) != 1 || got[0].Kind != tc.want || got[0].Secret.IsZero() != (tc.want == account.LetterNoPassword) {
				t.Errorf("the letters = %+v, want one %s", got, tc.want)
			}
		})
	}
}

// TestALinkEnds: each of these ends a link on its way and the step it opened, asked
// again in the last write (OWASP: a link is bound to its user and ends with its use).
func TestALinkEnds(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(t *testing.T, w *linkWorld){
		"the_day_is_over": func(_ *testing.T, w *linkWorld) { w.pass(24 * time.Hour) },
		"another_address": func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) { u.Username = "alice@work" })
		},
		"another_address_and_back": func(t *testing.T, w *linkWorld) {
			for _, name := range []string{"alice@work", "alice@home"} {
				w.pass(2 * time.Minute)
				p := w.sessionPrincipal(t, w.alice, w.now())
				if _, err := w.svc.BeginAddress(t.Context(), localClient, p, name); err != nil {
					t.Fatalf("BeginAddress: %v", err)
				}
				if _, err := w.svc.FinishAddress(t.Context(), localClient, p, w.digits(t).Reveal()); err != nil {
					t.Fatalf("FinishAddress: %v", err)
				}
			}
		},
		"corrected_by_an_admin_and_back": func(t *testing.T, w *linkWorld) {
			for _, name := range []string{"alice@work", "alice@home"} {
				if _, err := w.svc.UpdateUser(t.Context(), w.giver(t), w.alice.ID, account.UserChange{Username: &name}); err != nil {
					t.Fatalf("UpdateUser: %v", err)
				}
			}
			w.pass(time.Minute)
			w.confirm(t, w.alice)
		},
		"address_not_confirmed_now": func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) { u.ConfirmedAt = time.Time{} })
		},
		"turned_off":  func(t *testing.T, w *linkWorld) { w.change(t, w.alice, func(u *access.User) { u.Enabled = false }) },
		"mail_is_off": func(_ *testing.T, w *linkWorld) { w.set(account.Rules{HTTPSOrigin: testHTTPSOrigin}) },
		"the_provider_took_over": func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) {
				u.PasswordHash, u.OIDC = access.Hash{}, access.OIDCIdentity{Issuer: "https://idp.example", Subject: "alice"}
			})
		},
		"single_sign_on_alone": func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) {
				u.OIDC = access.OIDCIdentity{Issuer: "https://idp.example", Subject: "alice"}
			})
			storeMode(t, w.mem, account.SSOOnly)
		},
		"a_new_password": func(t *testing.T, w *linkWorld) {
			p := w.sessionPrincipal(t, w.alice, w.now())
			if _, err := w.svc.SetPassword(t.Context(), localClient, p, account.PasswordChange{Current: masked.NewSecret(goodPassword), Password: masked.NewSecret(chosenPassword)}); err != nil {
				t.Fatalf("SetPassword: %v", err)
			}
		},
		"a_temporary_password": func(t *testing.T, w *linkWorld) { issueTemp(t, w.sfFixture, account.OutOfBand("cli"), w.alice) },
		"another_link_used": func(t *testing.T, w *linkWorld) {
			w.pass(5 * time.Minute)
			ticket := w.open(t, w.link(t), account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
			if _, err := w.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword), true); err != nil {
				t.Fatalf("SetCredentialPassword: %v", err)
			}
		},
		"deleted": func(t *testing.T, w *linkWorld) {
			if err := w.mem.DeleteUser(t.Context(), w.alice.ID); err != nil {
				t.Fatalf("DeleteUser: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newLinkWorld(t, linkRules())
			secret := w.link(t)
			ticket := w.open(t, secret, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
			end(t, w)
			w.requireOver(t, "then", secret)
			if out, err := w.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword), false); !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("the step it had opened = %+v, %v; want ErrTokenInvalid", out, err)
			}
		})
	}
	t.Run("no_link_of_that_secret", func(t *testing.T) {
		t.Parallel()
		w := newLinkWorld(t, linkRules())
		_, rec := access.NewOneTimeToken(access.PurposeInvite, time.Hour, w.now())
		invite, _ := access.GenerateOpaqueToken()
		rec.Hash, rec.Username, rec.UserID = access.NewHash(access.HexSHA256(invite.Reveal())), "alice@home", w.alice.ID
		if err := w.mem.CreateOneTimeToken(t.Context(), rec); err != nil {
			t.Fatal(err)
		}
		w.requireOver(t, "an invite as", invite)
		w.requireOver(t, "a made-up", masked.NewSecret("made-up"))
	})
}

// TestASecondFactorSinceTheLink: a ticket older than the second factor asks for it.
func TestASecondFactorSinceTheLink(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	secret := w.link(t)
	ticket := w.open(t, secret, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
	sealTOTP(t, w.mem, w.sealer, w.alice)
	if _, err := w.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword), false); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the step from before the second factor = %v, want ErrTokenInvalid", err)
	}
	w.open(t, secret, account.NextSecondFactor, access.MethodTOTP)
}

// TestASecondFactorSinceTheNewPassword: under the rule the last step sets a second factor
// up, and it does not take the place of one that its person set up meanwhile.
func TestASecondFactorSinceTheNewPassword(t *testing.T) {
	t.Parallel()
	r := linkRules()
	r.RequireSecondFactor = true
	w := newLinkWorld(t, r)
	ticket := w.open(t, w.link(t), account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
	out, err := w.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword), false)
	enrol := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
	e, err := w.svc.PendingTOTPBegin(t.Context(), localClient, enrol)
	if err != nil {
		t.Fatalf("PendingTOTPBegin = %v", err)
	}
	hers := sealTOTP(t, w.mem, w.sealer, w.alice)
	theirs := secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text})
	if got, err := w.svc.PendingTOTPFinish(t.Context(), localClient, enrol, codeAt(theirs, w.now())); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the last step = %+v, %v; want ErrTokenInvalid", got, err)
	}
	out, err = w.step1(t.Context(), clientAt(70), "alice@home", goodPassword)
	p := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP)
	out, err = w.svc.SignInWithCode(t.Context(), clientAt(70), p.Ticket, codeAt(hers, w.now()))
	requireSignedIn(t, out, err, w.alice.ID)
}

// TestALinkAfterTheSecondFactorWasTurnedOff: whoever turned their second factor off keeps
// no recovery code that a link would ask for. Under the rule that everybody has one, the
// code stays, since the sign-in asks for it.
func TestALinkAfterTheSecondFactorWasTurnedOff(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	secret := sealTOTP(t, w.mem, w.sealer, w.alice)
	storeKnownRecoveryCode(t, w.sfFixture, w.alice)
	if err := w.svc.RemoveTOTP(t.Context(), localClient, w.sessionPrincipal(t, w.alice, w.now()), account.Removal{Proof: account.ProofCode(codeAt(secret, w.now()))}); err != nil {
		t.Fatalf("RemoveTOTP = %v", err)
	}
	if _, found, err := w.mem.RecoveryCodeByUserID(t.Context(), w.alice.ID); err != nil || found {
		t.Errorf("the recovery code is still there (%t, %v)", found, err)
	}
	w.open(t, w.link(t), account.NextSetCredential, access.MethodPassword, access.MethodPasskey)

	strict := linkRules()
	strict.RequireSecondFactor = true
	w = newLinkWorld(t, strict)
	w.enrol(t, w.alice, accesstest.NewPasskeyDevice(t))
	secret = sealTOTP(t, w.mem, w.sealer, w.alice)
	storeKnownRecoveryCode(t, w.sfFixture, w.alice)
	if err := w.svc.RemoveTOTP(t.Context(), localClient, w.sessionPrincipal(t, w.alice, w.now()), account.Removal{Proof: account.ProofCode(codeAt(secret, w.now()))}); err != nil {
		t.Fatalf("under the rule RemoveTOTP = %v", err)
	}
	if _, found, err := w.mem.RecoveryCodeByUserID(t.Context(), w.alice.ID); err != nil || !found {
		t.Errorf("under the rule the recovery code is gone (%t, %v)", found, err)
	}
}

// TestHowManyLinks holds the limits of one account: one mail in five minutes and five a
// day, and one that never came does not count for the day.
func TestHowManyLinks(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	ask := func(want int, when string) []account.Letter {
		t.Helper()
		got := w.asked(t, "alice@home")
		if len(got) != want {
			t.Fatalf("%s %d mails, want %d", when, len(got), want)
		}
		return got
	}
	lost := ask(1, "at first")
	lost[0].Done(errors.New("no such mailbox"))
	ask(0, "at once again, after one that never came,")
	for range 5 {
		w.pass(5 * time.Minute)
		ask(1, "every five minutes")[0].Done(nil)
		ask(0, "at once again")
	}
	w.pass(5 * time.Minute)
	ask(0, "the sixth of the day:")
	if n := len(eventsOf(w.events, account.EventPasswordLinkSent)); n != 6 {
		t.Errorf("password_link_sent = %d, want one for each mail and none for a request over the limit", n)
	}
	bob := w.confirm(t, passwordUser(t, w.mem, w.hasher, "bob@home", goodPassword))
	if got := w.asked(t, bob.Username); len(got) != 1 {
		t.Errorf("somebody else gets %d mails, want one", len(got))
	}
	w.pass(24 * time.Hour)
	ask(1, "a day later")
}

// TestAMailWithNoRoom: a letter the Mailer does not take is told to the log, never to
// whoever asked.
func TestAMailWithNoRoom(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	w.post.refuse = errors.New("full")
	if got := w.asked(t, "alice@home"); len(got) != 0 {
		t.Fatalf("the letters = %+v, want none", got)
	}
	if n := len(w.logs.Records("access.mail.link_refused")); n != 1 {
		t.Errorf("access.mail.link_refused is there %d times, want once", n)
	}
}

// TestALinkOnAKnownBrowser: the steps of a link count as the browser's it is opened in,
// so somebody who locked the authenticator app for new browsers keeps nobody out who
// opens their link in their own.
func TestALinkOnAKnownBrowser(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	app := sealTOTP(t, w.mem, w.sealer, w.alice)
	mine := clientAt(50)
	mine.Device = w.knownDevice("alice@home")
	lockMethod(t, w.sfFixture, "alice@home", access.MethodTOTP)
	secret := w.link(t)
	if out, err := w.svc.OpenLink(t.Context(), clientAt(51), secret); !errors.Is(err, account.ErrNoUsableMethod) {
		t.Errorf("in a new browser the link = %+v, %v; want ErrNoUsableMethod", out, err)
	}
	out, err := w.svc.OpenLink(t.Context(), mine, secret)
	p := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP)
	out, err = w.svc.SignInWithCode(t.Context(), mine, p.Ticket, codeAt(app, w.now()))
	pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
}

// TestTheSignInPageOffersALink holds State.PasswordLink to what ForgotPassword does.
func TestTheSignInPageOffersALink(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	offered := func() bool {
		t.Helper()
		st, err := w.svc.State(t.Context(), localClient)
		if err != nil {
			t.Fatalf("State: %v", err)
		}
		return st.PasswordLink
	}
	if !offered() {
		t.Error("with mail and an address no link is offered")
	}
	w.set(account.Rules{HTTPSOrigin: testHTTPSOrigin})
	if offered() {
		t.Error("without mail a link is offered")
	}
	w.set(account.Rules{Mail: true})
	if offered() {
		t.Error("without an address of the app a link is offered")
	}
}

// TestAskingAfterShutdown: Shutdown waits for the mails asked for before it.
func TestAskingAfterShutdown(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	if err := w.svc.ForgotPassword(t.Context(), clientAt(1), "alice@home"); err != nil {
		t.Fatal(err)
	}
	if err := w.svc.Shutdown(context.WithoutCancel(t.Context())); err != nil {
		t.Fatal(err)
	}
	if err := w.svc.ForgotPassword(t.Context(), clientAt(2), "alice@home"); !errors.Is(err, account.ErrServiceClosed) {
		t.Errorf("after Shutdown = %v, want ErrServiceClosed", err)
	}
}

// TestMailNeedsAMailer: Rules.Mail without Config.Mailer is refused as the rules are.
func TestMailNeedsAMailer(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	f.set(linkRules())
	var re *account.RulesError
	if _, err := f.svc.State(t.Context(), localClient); !errors.As(err, &re) || re.Field != "Mail" {
		t.Errorf("Rules.Mail without a Mailer = %v, want a RulesError about Mail", err)
	}
}
