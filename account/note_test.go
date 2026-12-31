package account_test

import (
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// noteWorld is a linkWorld with alice signed in on a browser that says what it is.
func newNoteWorld(t *testing.T) (*linkWorld, access.Principal) {
	t.Helper()
	w := newLinkWorld(t, linkRules())
	return w, w.sessionPrincipal(t, w.alice, w.now())
}

// notes are the letters since the last call.
func (w *linkWorld) notes(t *testing.T) []account.Letter {
	t.Helper()
	w.post.mu.Lock()
	defer w.post.mu.Unlock()
	got := w.post.letters
	w.post.letters = nil
	return got
}

func (w *linkWorld) requireNote(t *testing.T, what string, kind account.EventKind, by account.ActivityBy) {
	t.Helper()
	got := w.notes(t)
	if len(got) != 1 || got[0].Kind != account.LetterChange || got[0].Change != kind || got[0].By != by || got[0].To != "alice@home" || got[0].Origin != testHTTPSOrigin || got[0].At.IsZero() || !got[0].Secret.IsZero() {
		t.Fatalf("after %s the letters are %+v, want one note to alice@home about %s by %q", what, got, kind, by)
	}
}

// TestAPersonHearsOfAChange: NIST SP 800-63B-4 sec. 4.6 asks for a note when an
// authenticator is bound and an account is recovered. One act writes several entries of
// the log and sends one mail.
func TestAPersonHearsOfAChange(t *testing.T) {
	t.Parallel()
	w, p := newNoteWorld(t)
	set, err := w.svc.SetPassword(t.Context(), localClient, p, account.PasswordChange{Current: masked.NewSecret(goodPassword), Password: masked.NewSecret(chosenPassword)})
	if err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	w.requireNote(t, "a new password", account.EventPasswordChanged, account.BySelf)

	p = w.principal(t, set.Issued.Token)
	if _, err := w.register(t, p, accesstest.NewPasskeyDevice(t)); err != nil {
		t.Fatal(err)
	}
	w.requireNote(t, "a new passkey", account.EventPasskeyAdded, account.BySelf)

	w.pass(time.Minute)
	issueTemp(t, w.sfFixture, account.OutOfBand("cli"), w.alice)
	w.requireNote(t, "a temporary password from the server", account.EventTemporaryPasswordSet, account.ByServer)

	root := storedUser(t, w.mem, 1)
	admin := w.sessionPrincipal(t, root, w.now())
	off := false
	if _, err := w.svc.UpdateUser(t.Context(), admin, w.alice.ID, account.UserChange{Enabled: &off}); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	w.requireNote(t, "an admin turned the account off", account.EventUserDisabled, account.ByAdmin)
}

// TestAPersonHearsOfTheirRecoveryCode: NIST SP 800-63B-4 sec. 4.6 asks for a note after a
// recovery and with a new recovery code.
func TestAPersonHearsOfTheirRecoveryCode(t *testing.T) {
	t.Parallel()
	w, p := newNoteWorld(t)
	secret := sealTOTP(t, w.mem, w.sealer, w.alice)
	storeKnownRecoveryCode(t, w.sfFixture, w.alice)
	code, err := w.svc.RegenerateRecoveryCode(t.Context(), localClient, p, account.ProofCode(codeAt(secret, w.now())))
	if err != nil {
		t.Fatalf("RegenerateRecoveryCode: %v", err)
	}
	w.requireNote(t, "a new recovery code", account.EventRecoveryCodeReplaced, account.BySelf)

	out, err := w.svc.SignInWithRecoveryCode(t.Context(), localClient, again(t, w.sfFixture, localClient), code.Reveal())
	next := recovered(t, out, err, access.MethodTOTP, access.MethodPasskey).Ticket
	if got := w.notes(t); len(got) != 0 {
		t.Fatalf("a recovery that may still be abandoned sent %+v", got)
	}
	if _, _, err := pendingEnrolTOTP(t, w.sfFixture, localClient, next); err != nil {
		t.Fatalf("PendingTOTPFinish: %v", err)
	}
	w.requireNote(t, "a recovery", account.EventRecoveryCodeUsed, account.BySelf)
}

// TestANewAddress is told to the one before, whoever changed it (ASVS 5.0 V6.3.7), and
// to nobody where that one was never confirmed.
func TestANewAddress(t *testing.T) {
	t.Parallel()
	for _, confirmed := range []bool{true, false} {
		w, p := newNoteWorld(t)
		if !confirmed {
			w.change(t, w.alice, func(u *access.User) { u.ConfirmedAt = time.Time{} })
		}
		if _, err := w.svc.BeginAddress(t.Context(), localClient, p, "alice@work.example"); err != nil {
			t.Fatal(err)
		}
		digits := w.notes(t)
		if len(digits) != 1 || digits[0].Kind != account.LetterAddressCode {
			t.Fatalf("the letters are %+v, want the digits", digits)
		}
		if _, err := w.svc.FinishAddress(t.Context(), localClient, p, digits[0].Secret.Reveal()); err != nil {
			t.Fatal(err)
		}
		if confirmed {
			w.requireNote(t, "a new address of her own", account.EventUserRenamed, account.BySelf)
		} else if got := w.notes(t); len(got) != 0 {
			t.Errorf("the letters are %+v, want none to an address nobody confirmed", got)
		}
		root := w.sessionPrincipal(t, storedUser(t, w.mem, 1), w.now())
		name := "alicia@home"
		if _, err := w.svc.UpdateUser(t.Context(), root, w.alice.ID, account.UserChange{Username: &name}); err != nil {
			t.Fatal(err)
		}
		if got := w.notes(t); len(got) != 1 || got[0].To != "alice@work.example" || got[0].By != account.ByAdmin {
			t.Errorf("after an admin's correction the letters are %+v, want one to alice@work.example", got)
		}
	}
}

// TestWhatNobodyIsTold: what somebody does to their own sign-ins, a sign-in, a new
// account and an app without mail.
func TestWhatNobodyIsTold(t *testing.T) {
	t.Parallel()
	w, p := newNoteWorld(t)
	w.sessionPrincipal(t, w.alice, w.now())
	if err := w.svc.RevokeOtherSessions(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := w.login(t.Context(), clientAt(60), "alice@home", goodPassword); err != nil {
		t.Fatal(err)
	}
	if got := w.notes(t); len(got) != 0 {
		t.Errorf("her own sign-ins: %+v, want no note", got)
	}
	w.set(account.Rules{HTTPSOrigin: testHTTPSOrigin})
	if _, err := w.svc.SetPassword(t.Context(), localClient, p, account.PasswordChange{Current: masked.NewSecret(goodPassword), Password: masked.NewSecret(chosenPassword)}); err != nil {
		t.Fatal(err)
	}
	if got := w.notes(t); len(got) != 0 {
		t.Errorf("while mail is off: %+v, want no note", got)
	}
}

// TestManyNotes: ten an hour, then one that says there were more, then none.
func TestManyNotes(t *testing.T) {
	t.Parallel()
	w, _ := newNoteWorld(t)
	for range 13 {
		if _, err := w.svc.CreateAPIKey(t.Context(), account.As(w.sessionPrincipal(t, w.alice, w.now())), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: userRights}); err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
	}
	got := w.notes(t)
	if len(got) != 11 {
		t.Fatalf("%d mails about 13 keys, want 11", len(got))
	}
	for i, l := range got[:10] {
		if l.Kind != account.LetterChange || l.Change != account.EventKeyMinted {
			t.Errorf("mail %d = %+v, want a note about the key", i+1, l)
		}
	}
	if got[10].Kind != account.LetterMore {
		t.Errorf("the last = %+v, want one that says there were more", got[10])
	}
}

// TestANoteWithNoRoom: the log says that a note did not go out, about what, and to nobody's
// address; the change stands.
func TestANoteWithNoRoom(t *testing.T) {
	t.Parallel()
	w, p := newNoteWorld(t)
	w.post.refuse = errors.New("full")
	if _, err := w.svc.CreateAPIKey(t.Context(), account.As(p), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: userRights}); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	lines := w.logs.Records("access.mail.note_refused")
	if len(lines) != 1 {
		t.Fatalf("access.mail.note_refused is there %d times, want once", len(lines))
	}
	lines[0].Attrs(func(a slog.Attr) bool {
		if strings.Contains(a.Value.String(), "alice") {
			t.Errorf("%s = %s", a.Key, a.Value)
		}
		return true
	})
}

// TestNotedKinds are kinds there are, each once.
func TestNotedKinds(t *testing.T) {
	t.Parallel()
	all := account.EventKinds()
	seen := map[account.EventKind]bool{}
	for _, k := range account.NotedKinds() {
		if !slices.Contains(all, k) || seen[k] {
			t.Errorf("%s is no kind or stands there twice", k)
		}
		seen[k] = true
	}
}
