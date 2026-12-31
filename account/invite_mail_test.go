package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// giver is the owner of w signed in, who invites people.
func (w *linkWorld) giver(t *testing.T) access.Principal {
	t.Helper()
	return w.sessionPrincipalAt(t, storedUser(t, w.mem, 1), w.now(), w.now())
}

func (w *linkWorld) invite(t *testing.T, name string, how account.Delivery) (account.IssuedToken, error) {
	t.Helper()
	return w.svc.CreateInvite(t.Context(), w.giver(t), account.NewUser{Username: name, Rights: userRights}, 0, how)
}

// listed is the one open invitation, as the list shows it.
func (w *linkWorld) listed(t *testing.T) account.ListedToken {
	t.Helper()
	all, err := w.svc.Tokens(t.Context(), w.giver(t))
	if err != nil || len(all) != 1 {
		t.Fatalf("the list has %d invitations, %v; want one", len(all), err)
	}
	return all[0]
}

// TestAnInviteByMail goes to the address alone: whoever gave it never sees the link, and
// whoever accepts it has the mailbox, so the address is confirmed from the start. By
// link nothing is confirmed.
func TestAnInviteByMail(t *testing.T) {
	t.Parallel()
	for _, how := range []account.Delivery{account.DeliverMail, account.DeliverLink} {
		t.Run(string(how), func(t *testing.T) {
			t.Parallel()
			w := newLinkWorld(t, linkRules())
			it, err := w.invite(t, "carol@home", how)
			if err != nil {
				t.Fatalf("CreateInvite = %v", err)
			}
			got, secret := w.notes(t), it.Plaintext
			if how == account.DeliverMail {
				if !it.Plaintext.IsZero() {
					t.Error("the giver got the link of an invitation by mail")
				}
				if len(got) != 1 || got[0].Kind != account.LetterInvitation || got[0].To != "carol@home" || got[0].Origin != testHTTPSOrigin || !got[0].Until.Equal(it.ExpiresAt) {
					t.Fatalf("the letters are %+v, want one invitation to carol until %v", got, it.ExpiresAt)
				}
				secret = got[0].Secret
			} else if len(got) != 0 {
				t.Errorf("by link the letters are %+v, want none", got)
			}
			out, err := w.svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: secret, Password: masked.NewSecret(chosenPassword)})
			if err != nil {
				t.Fatalf("AcceptInvitePassword = %v", err)
			}
			if carol := storedUser(t, w.mem, out.SignedIn.User.ID); carol.ConfirmedAt.IsZero() != (how == account.DeliverLink) {
				t.Errorf("carol's address is confirmed at %v, invited by %s", carol.ConfirmedAt, how)
			}
			if notes := w.notes(t); len(notes) != 0 {
				t.Errorf("about her own new account carol gets %+v, want nothing", notes)
			}
		})
	}
}

// TestHowAnInviteIsOnItsWay holds what the list says of the mail.
func TestHowAnInviteIsOnItsWay(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	if _, err := w.invite(t, "carol@home", account.DeliverMail); err != nil {
		t.Fatal(err)
	}
	l := w.notes(t)[0]
	state := func(want account.InviteMail) {
		t.Helper()
		if got := w.listed(t).Mail; got != want {
			t.Errorf("the list says %q, want %q", got, want)
		}
	}
	state(account.InviteMailWaiting)
	l.Done(nil)
	state(account.InviteMailSent)
	l.Done(errors.New("no such mailbox"))
	state(account.InviteMailFailed)

	first := w.listed(t).Token
	it, err := w.svc.SendInvite(t.Context(), w.giver(t), first.ID)
	if err != nil || !it.Plaintext.IsZero() || it.ID == first.ID {
		t.Fatalf("SendInvite = %+v, %v; want another one and no link", it, err)
	}
	again := w.notes(t)
	if len(again) != 1 || again[0].To != "carol@home" {
		t.Fatalf("sent again the letters are %+v, want one to carol", again)
	}
	state(account.InviteMailWaiting)
	if now := w.listed(t).Token; now.ExpiresAt.Sub(now.CreatedAt) != first.ExpiresAt.Sub(first.CreatedAt) || now.Username != "carol@home" || len(now.Rights) != len(first.Rights) {
		t.Errorf("sent again it is %+v, want the same as %+v from now on", now, first)
	}
	if _, err := w.svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: l.Secret, Password: masked.NewSecret(chosenPassword)}); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the link from before = %v, want ErrTokenInvalid", err)
	}
	if _, err := w.svc.SendInvite(t.Context(), w.giver(t), first.ID); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("sending the one from before = %v, want ErrNotFound", err)
	}
	other := otherProcess(t, w.cfg)
	svc, err := account.New(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Shutdown(t.Context()) })
	all, err := svc.Tokens(t.Context(), w.giver(t))
	if err != nil || len(all) != 1 || all[0].Mail != account.InviteMailUnknown {
		t.Errorf("after a restart the list is %+v, %v; want it to say that nobody knows", all, err)
	}
}

// TestAnInviteThatWasNotMade costs nothing of the hour's share.
func TestAnInviteThatWasNotMade(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	for range 50 {
		if _, err := w.invite(t, "alice@home", account.DeliverMail); !errors.Is(err, account.ErrUsernameTaken) {
			t.Fatalf("an invite for a name that is taken = %v, want ErrUsernameTaken", err)
		}
	}
	if _, err := w.invite(t, "newcomer@home", account.DeliverMail); err != nil {
		t.Errorf("the invite after them = %v, want it sent", err)
	}
}

// TestAnInviteThatCannotGo stores nothing: without mail, with a full queue, and over the
// fifty an hour of one giver.
func TestAnInviteThatCannotGo(t *testing.T) {
	t.Parallel()
	none := func(w *linkWorld) {
		t.Helper()
		if all, err := w.svc.Tokens(t.Context(), w.giver(t)); err != nil || len(all) != 0 {
			t.Errorf("the list has %d invitations, %v; want none", len(all), err)
		}
	}
	w := newLinkWorld(t, linkRules())
	w.set(account.Rules{HTTPSOrigin: testHTTPSOrigin})
	if _, err := w.invite(t, "carol@home", account.DeliverMail); !errors.Is(err, account.ErrMailOff) {
		t.Errorf("without mail = %v, want ErrMailOff", err)
	}
	none(w)
	w.set(linkRules())
	for refusal, want := range map[error]error{errors.New("full"): account.ErrMailBusy, account.ErrNoPage: account.ErrMailOff} {
		w.post.refuse = refusal
		if _, err := w.invite(t, "carol@home", account.DeliverMail); !errors.Is(err, want) {
			t.Errorf("with a Mailer that says %v = %v, want %v", refusal, err, want)
		}
		none(w)
	}
	w.post.refuse = nil
	if _, err := w.invite(t, "carol@home", account.DeliverMail); err != nil {
		t.Fatal(err)
	}
	before := w.listed(t).Token
	w.post.refuse = errors.New("full")
	if _, err := w.svc.SendInvite(t.Context(), w.giver(t), before.ID); !errors.Is(err, account.ErrMailBusy) {
		t.Errorf("sending it again with a full queue = %v, want ErrMailBusy", err)
	}
	if now := w.listed(t); now.Token.ID != before.ID || now.Mail != account.InviteMailWaiting {
		t.Errorf("after that the list has %+v, want the invitation from before, which still works", now)
	}
	w.post.refuse = nil
	if err := w.svc.RevokeInvite(t.Context(), w.giver(t), before.ID); err != nil {
		t.Fatal(err)
	}
	w.pass(time.Hour)
	for i := range 50 {
		if _, err := w.invite(t, "carol@home", account.DeliverMail); err != nil {
			t.Fatalf("invitation %d = %v", i+1, err)
		}
	}
	var re *ratelimit.RefusedError
	if _, err := w.invite(t, "carol@home", account.DeliverMail); !errors.As(err, &re) || re.RetryAfter != time.Hour {
		t.Errorf("the fifty-first of the hour = %v, want refused for an hour", err)
	}
	if _, err := w.invite(t, "carol@home", account.DeliverLink); err != nil {
		t.Errorf("one by link = %v, want it given", err)
	}
}
