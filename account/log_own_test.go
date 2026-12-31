package account_test

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// ownLogWorld holds alice, bob and an admin, and appends made-up entries.
type ownLogWorld struct {
	t     *testing.T
	p     *pwFixture
	alice *access.User
	bob   *access.User
	root  *access.User
}

func newOwnLogWorld(t *testing.T) *ownLogWorld {
	t.Helper()
	p := newPW(t, pwOptions{})
	return &ownLogWorld{
		t: t, p: p, root: mustOwner(t, p.mem, "root@home"),
		alice: passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword), bob: mustUser(t, p.mem, "bob@home", userRights),
	}
}

// entry is one about u by actor, with everything a reader could learn of that
// actor.
func (w *ownLogWorld) entry(u *access.User, kind account.EventKind, actor account.EventActor) uint64 {
	w.t.Helper()
	e := account.LogEntry{
		At: time.Now(), IP: netip.MustParseAddr("192.0.2.77"), Class: account.LogClassChange,
		ActorLabel: "the actor's laptop", ActorUserAgent: "the actor's browser", ActorKeySuffix: "wxyz", ActorUsername: "the actor's name", Detail: "the actor's words",
		Event: account.Event{At: time.Now(), Kind: kind, UserID: u.ID, Actor: actor, Added: []string{"read"}, KeyID: 9},
	}
	if err := accesstest.Direct(w.p.mem).AppendLog(w.t.Context(), &e); err != nil {
		w.t.Fatalf("AppendLog = %v", err)
	}
	return wholeSeq(w.t, w.p.mem)
}

// wholeSeq is the Seq of the newest entry.
func wholeSeq(t *testing.T, s account.Store) uint64 {
	t.Helper()
	entries := logOf(t, s)
	return entries[len(entries)-1].Event.Seq
}

func (w *ownLogWorld) read(f account.ActivityFilter) account.ActivityPage {
	w.t.Helper()
	page, err := w.p.svc.Activity(w.t.Context(), w.p.sessionPrincipal(w.t, w.alice, time.Now()), f)
	if err != nil {
		w.t.Fatalf("Activity = %v", err)
	}
	return page
}

func seqs(page account.ActivityPage) []uint64 {
	var out []uint64
	for i := range page.Entries {
		out = append(out, page.Entries[i].Event.Seq)
	}
	return out
}

// The standard's rule 4.7: a person sees the entries about their own account and
// nothing else, and of whoever else acted only what kind of actor it was.
func TestActivityTellsOnesOwnAndNoMore(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		actor func(w *ownLogWorld) account.EventActor
		by    account.ActivityBy
		told  bool // the actor's address, name, label, agent, key and words
	}{
		"oneself":                {func(w *ownLogWorld) account.EventActor { return account.EventActor{UserID: w.alice.ID, SessionID: "s"} }, account.BySelf, true},
		"a_key_of_ones_own":      {func(w *ownLogWorld) account.EventActor { return account.EventActor{UserID: w.alice.ID, KeyID: 4} }, account.ByKey, true},
		"a_password_of_ones_own": {func(w *ownLogWorld) account.EventActor { return account.EventActor{UserID: w.alice.ID} }, "", true},
		"nobody_signed_in":       {func(*ownLogWorld) account.EventActor { return account.EventActor{} }, "", true},
		"an_admin":               {func(w *ownLogWorld) account.EventActor { return account.EventActor{UserID: w.root.ID, SessionID: "s"} }, account.ByAdmin, false},
		"somebody_elses_key":     {func(w *ownLogWorld) account.EventActor { return account.EventActor{UserID: w.root.ID, KeyID: 4} }, account.ByAdmin, false},
		"a_key_of_nobody":        {func(*ownLogWorld) account.EventActor { return account.EventActor{KeyID: 4} }, account.ByAdmin, false},
		"the_server":             {func(*ownLogWorld) account.EventActor { return account.EventActor{OutOfBand: "cli"} }, account.ByServer, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newOwnLogWorld(t)
			seq := w.entry(w.alice, account.EventRightsChanged, tc.actor(w))
			page := w.read(account.ActivityFilter{})
			if len(page.Entries) != 1 || page.Entries[0].Event.Seq != seq || page.Entries[0].By != tc.by {
				t.Fatalf("Activity = %+v, want the one entry by %q", page.Entries, tc.by)
			}
			e := page.Entries[0]
			if !slices.Equal(e.Event.Added, []string{"read"}) || e.Event.KeyID != 9 || e.Event.Kind != account.EventRightsChanged {
				t.Errorf("the change reads %+v, want what it was", e.Event)
			}
			for what, there := range map[string]bool{
				"address": e.IP.IsValid(), "name": e.ActorUsername != "", "label": e.ActorLabel != "", "user agent": e.ActorUserAgent != "", "key": e.ActorKeySuffix != "", "words": e.Detail != "",
			} {
				if there != tc.told {
					t.Errorf("the actor's %s is told: %t, want %t", what, there, tc.told)
				}
			}
			if known := e.Event.Actor != (account.EventActor{}); known && !tc.told {
				t.Errorf("Actor = %+v, want nothing of somebody else", e.Event.Actor)
			}
		})
	}
}

// A temporary password that somebody else read first: what they made of it stands
// there without saying that it was the person.
func TestActivityOfAStolenTemporaryPassword(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	mustOwner(t, f.mem, "root@home")
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	temporary := issueTemp(t, f, account.OutOfBand("cli"), alice)
	thief := clientAt(66)
	out, err := f.step1(t.Context(), thief, "alice@home", temporary)
	ticket := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
	if _, err := f.svc.SetCredentialPassword(t.Context(), thief, ticket, masked.NewSecret(chosenPassword), false); err != nil {
		t.Fatalf("SetCredentialPassword = %v", err)
	}
	page, err := f.svc.Activity(t.Context(), f.sessionPrincipal(t, storedUser(t, f.mem, alice.ID), time.Now()), account.ActivityFilter{})
	if err != nil {
		t.Fatalf("Activity = %v", err)
	}
	by := map[account.EventKind]account.Activity{}
	for i := range page.Entries {
		by[page.Entries[i].Event.Kind] = page.Entries[i]
	}
	if e, ok := by[account.EventTemporaryPasswordSet]; !ok || e.By != account.ByServer {
		t.Errorf("temporary_password_set = %+v, %t; want it by the server", e, ok)
	}
	for _, kind := range []account.EventKind{account.EventTemporaryPasswordUsed, account.EventPasswordSet} {
		if e, ok := by[kind]; !ok || e.By != "" || e.IP != thief.IP() {
			t.Errorf("%s = %+v, %t; want it by nobody signed in, with the address it came from", kind, e, ok)
		}
	}
}

// Somebody else signs in on the browser alice was signed in on: she reads that
// her sign-in ended there, and nothing of them.
func TestActivityWhenSomebodyElseSignsInHere(t *testing.T) {
	t.Parallel()
	w := newOwnLogWorld(t)
	passwordUser(t, w.p.mem, w.p.hasher, "carol@home", goodPassword)
	in, err := w.p.login(t.Context(), clientAt(1), "alice@home", goodPassword)
	if err != nil {
		t.Fatalf("alice's sign-in = %v", err)
	}
	c := clientAt(2)
	c.UserAgent, c.Presented = "carol's browser", in.Session.TokenHash
	if _, err := w.p.login(t.Context(), c, "carol@home", goodPassword); err != nil {
		t.Fatalf("carol's sign-in = %v", err)
	}
	page := w.read(account.ActivityFilter{Kinds: []account.EventKind{account.EventSessionRevoked}})
	if len(page.Entries) != 1 {
		t.Fatalf("session_revoked = %+v, want one", page.Entries)
	}
	if e := page.Entries[0]; e.By != "" || e.Detail != account.LogDetailSignedInAgain || e.IP.IsValid() || e.ActorUserAgent != "" {
		t.Errorf("the entry = %+v, want no address and no browser of carol's", e)
	}
}

// Somebody who came by an invite that a key issued is not told which key.
func TestActivityHidesTheInvitingKey(t *testing.T) {
	t.Parallel()
	w := newOwnLogWorld(t)
	w.entry(w.alice, account.EventUserCreated, account.EventActor{})
	if e := w.read(account.ActivityFilter{}).Entries[0]; e.Event.KeyID != 0 {
		t.Errorf("KeyID = %d, want none", e.Event.KeyID)
	}
}

func TestActivityPagesThroughOnesOwn(t *testing.T) {
	t.Parallel()
	w := newOwnLogWorld(t)
	var own []uint64
	for range 6 { // each beside an entry about bob, and one that alice made about him
		own = append(own, w.entry(w.alice, account.EventPasswordChanged, account.EventActor{UserID: w.alice.ID, SessionID: "s"}))
		w.entry(w.bob, account.EventPasswordChanged, account.EventActor{UserID: w.bob.ID})
		w.entry(w.bob, account.EventRightsChanged, account.EventActor{UserID: w.alice.ID})
	}
	down := slices.Clone(own)
	slices.Reverse(down)
	if got := seqs(w.read(account.ActivityFilter{Limit: 4})); !slices.Equal(got, down[:4]) {
		t.Errorf("the newest four = %v, want %v", got, down[:4])
	}
	if got := seqs(w.read(account.ActivityFilter{Limit: 4, BeforeSeq: down[3]})); !slices.Equal(got, down[4:]) {
		t.Errorf("the page after it = %v, want %v", got, down[4:])
	}
	if got := seqs(w.read(account.ActivityFilter{OldestFirst: true, AfterSeq: own[0]})); !slices.Equal(got, own[1:]) {
		t.Errorf("from the second on = %v, want %v", got, own[1:])
	}
	if got := seqs(w.read(account.ActivityFilter{Kinds: []account.EventKind{account.EventRightsChanged}})); len(got) != 0 {
		t.Errorf("changed rights = %v, want none of hers", got)
	}
}

func TestActivityRefuses(t *testing.T) {
	t.Parallel()
	w := newOwnLogWorld(t)
	pr := w.p.sessionPrincipal(t, w.alice, time.Now())
	key := pr
	key.SessionID, key.KeyID = "", 4
	if _, err := w.p.svc.Activity(t.Context(), key, account.ActivityFilter{}); !errors.Is(err, account.ErrSessionRequired) {
		t.Errorf("Activity for an API key = %v, want ErrSessionRequired", err)
	}
	pr.Secure = false
	if _, err := w.p.svc.Activity(t.Context(), pr, account.ActivityFilter{}); !errors.Is(err, access.ErrHTTPSRequired) {
		t.Errorf("Activity over plain HTTP = %v, want ErrHTTPSRequired", err)
	}
	pr.Secure = true
	if _, err := w.p.svc.Activity(t.Context(), pr, account.ActivityFilter{Limit: account.MaxLogPage + 1}); !errors.Is(err, account.ErrLogFilterInvalid) {
		t.Errorf("Activity past the largest page = %v, want ErrLogFilterInvalid", err)
	}
}

// Wrong passwords stand in no log, so the page says how many there were in a
// row, from browsers the account does not know.
func TestActivityCountsFailedTries(t *testing.T) {
	t.Parallel()
	w := newOwnLogWorld(t)
	if got := w.read(account.ActivityFilter{}).FailedTries; got == nil || len(got) != 0 {
		t.Errorf("FailedTries before any = %#v, want none", got)
	}
	wrongOn(t, w.p, clientAt(1), 3)
	w.p.failN(t, clientAt(2), "bob@home", 2)
	want := []account.FailedTries{{Method: access.MethodPassword, Count: 3}}
	same := func(a, b account.FailedTries) bool {
		return a.Method == b.Method && a.Count == b.Count && a.Locked == b.Locked
	}
	if got := w.read(account.ActivityFilter{}).FailedTries; !slices.EqualFunc(got, want, same) {
		t.Errorf("FailedTries = %+v, want %+v", got, want)
	}
	w.p.failN(t, clientAt(1), "alice@home", account.FailureCap-3)
	want[0].Count, want[0].Locked = account.FailureCap, true
	if got := w.read(account.ActivityFilter{}).FailedTries; !slices.EqualFunc(got, want, same) {
		t.Errorf("FailedTries once locked = %+v, want %+v", got, want)
	}
}
