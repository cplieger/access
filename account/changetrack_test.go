package account_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

func TestTrackChange(t *testing.T) {
	t.Parallel()
	t.Run("tags_each_committed_change_on_its_lead", func(t *testing.T) {
		t.Parallel()
		w := newOpWorld(t, worldOptions{})
		p := w.recent(t, w.root)
		ctx, rec, err := account.TrackChange(t.Context(), "toast_1")
		if err != nil || rec == nil {
			t.Fatalf("TrackChange = %v, %v", rec, err)
		}
		before := logOf(t, w.mem)
		target := w.user(t)
		if _, err := w.svc.UpdateUser(ctx, p, target.ID, account.UserChange{Role: new(access.RoleAdmin), Enabled: new(false)}); err != nil {
			t.Fatalf("UpdateUser = %v", err)
		}
		entries := logSince(t, w.mem, before)
		if len(entries) < 2 {
			t.Fatalf("entries = %+v, want a change of at least two", entries)
		}
		for i, e := range entries {
			want := ""
			if i == 0 {
				want = "toast_1"
			}
			if e.Tag != want || e.Event.Change != entries[0].Event.Seq {
				t.Errorf("entry %d (%s) Tag %q Change %d, want %q and the lead's Seq %d", i, e.Event.Kind, e.Tag, e.Event.Change, want, entries[0].Event.Seq)
			}
		}
		if id := rec.ID(); id != entries[0].Event.Seq {
			t.Errorf("ID() = %d, want the committed change's %d", id, entries[0].Event.Seq)
		}
		if _, err := w.svc.CreateUser(ctx, account.As(p), account.NewUser{Username: w.name("second"), Role: access.RoleUser}); err != nil {
			t.Fatalf("CreateUser = %v", err)
		}
		last := logOf(t, w.mem)
		if lead := last[len(last)-1]; rec.ID() != lead.Event.Seq || lead.Tag != "toast_1" {
			t.Errorf("after a second change ID() = %d and its lead %+v, want the last change's Seq %d, tagged", rec.ID(), lead, lead.Event.Seq)
		}
	})
	t.Run("refused_or_empty_operation_records_none", func(t *testing.T) {
		t.Parallel()
		w := newOpWorld(t, worldOptions{})
		ctx, rec, err := account.TrackChange(t.Context(), "x")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.svc.UpdateUser(ctx, w.recent(t, w.alice), w.root.ID, account.UserChange{Enabled: new(false)}); err == nil {
			t.Fatal("alice disabling root = nil, want a refusal")
		}
		if _, err := w.svc.UpdateProfile(ctx, w.recent(t, w.alice), "Alice"); err != nil {
			t.Fatalf("UpdateProfile = %v", err)
		}
		if id := rec.ID(); id != 0 {
			t.Errorf("ID() after a refused operation and one that logs nothing = %d, want 0", id)
		}
	})
	t.Run("empty_tag_records_untagged", func(t *testing.T) {
		t.Parallel()
		w := newOpWorld(t, worldOptions{})
		ctx, rec, err := account.TrackChange(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.svc.CreateUser(ctx, account.As(w.recent(t, w.root)), account.NewUser{Username: w.name("u"), Role: access.RoleUser}); err != nil {
			t.Fatalf("CreateUser = %v", err)
		}
		last := logOf(t, w.mem)
		if lead := last[len(last)-1]; lead.Tag != "" || rec.ID() != lead.Event.Seq {
			t.Errorf("lead %+v and ID() %d, want untagged and recorded", lead, rec.ID())
		}
	})
	for _, bad := range []string{strings.Repeat("a", 65), "Toast", "toast.1", "toast-1", "toast 1", "é"} {
		t.Run("refuses_"+strings.NewReplacer(".", "dot", " ", "space").Replace(bad[:min(len(bad), 8)]), func(t *testing.T) {
			t.Parallel()
			parent := t.Context()
			ctx, rec, err := account.TrackChange(parent, bad)
			if _, isTag := errors.AsType[*account.ChangeTagError](err); !isTag || rec != nil || ctx != parent {
				t.Errorf("TrackChange(%q) = %v, %v, ctx changed %t; want a *ChangeTagError, no record and the ctx as given", bad, rec, err, ctx != parent)
			}
		})
	}
	t.Run("accepts_64_bytes", func(t *testing.T) {
		t.Parallel()
		if _, _, err := account.TrackChange(t.Context(), strings.Repeat("a_0", 21)+"z"); err != nil {
			t.Errorf("a 64-byte tag = %v, want accepted", err)
		}
	})
}

// TestLogHeads: LogHead answers the last committed Seq and EndHead the last
// end of sessions, each 0 on a new store and kept past a prune.
func TestLogHeads(t *testing.T) {
	t.Parallel()
	w := newOpWorld(t, worldOptions{empty: true})
	heads := func() (uint64, uint64) {
		t.Helper()
		h, err := w.svc.LogHead(t.Context())
		e, endErr := w.svc.EndHead(t.Context())
		if err != nil || endErr != nil {
			t.Fatalf("LogHead, EndHead = %v, %v", err, endErr)
		}
		return h, e
	}
	if h, e := heads(); h != 0 || e != 0 {
		t.Errorf("a new store's heads = %d, %d, want 0, 0", h, e)
	}
	owner := mustOwner(t, w.mem, "owner")
	p := w.recent(t, owner)
	w.recent(t, owner)
	if err := w.svc.RevokeOtherSessions(t.Context(), p); err != nil {
		t.Fatalf("RevokeOtherSessions = %v", err)
	}
	all := logOf(t, w.mem)
	end := all[len(all)-1].Event.Seq
	if _, err := w.svc.CreateUser(t.Context(), account.As(p), account.NewUser{Username: "bob", Role: access.RoleUser}); err != nil {
		t.Fatalf("CreateUser = %v", err)
	}
	all = logOf(t, w.mem)
	head := all[len(all)-1].Event.Seq
	pruneAllLog(t, w.mem)
	if h, e := heads(); h != head || e != end {
		t.Errorf("heads after a user creation and a prune of every entry = %d, %d, want %d, %d", h, e, head, end)
	}
	if err := w.svc.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.LogHead(t.Context()); !errors.Is(err, account.ErrServiceClosed) {
		t.Errorf("LogHead after Shutdown = %v, want ErrServiceClosed", err)
	}
	if _, err := w.svc.EndHead(t.Context()); !errors.Is(err, account.ErrServiceClosed) {
		t.Errorf("EndHead after Shutdown = %v, want ErrServiceClosed", err)
	}
}

// pruneAllLog removes every entry s holds, by age.
func pruneAllLog(t *testing.T, s account.Store) {
	t.Helper()
	for _, class := range account.LogClasses() {
		if _, err := accesstest.Direct(s).PruneLog(t.Context(), account.LogPrune{Class: class, Before: time.Now().Add(time.Hour), Limit: wholeLog}); err != nil {
			t.Fatalf("PruneLog: %v", err)
		}
	}
}

// TestPolicyApplyTakesNoTag: TrackChange tags the changes an operation
// commits, and the write applying a changed session policy is no change of
// the operation that verified first: the second-factor rule's partial end
// is written untagged, and the record names the sign-in's own change.
func TestPolicyApplyTakesNoTag(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
	bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
	if _, err := f.login(t.Context(), localClient, "bob", goodPassword); err != nil {
		t.Fatalf("bob's one-factor sign-in = %v", err)
	}
	alice, ticket, secret := codeTicket(t, f, clientAt(1))
	f.set(secondFactorOn(account.Rules{SecondFactorOptional: true}))
	before := logOf(t, f.mem)
	ctx, rec, err := account.TrackChange(t.Context(), "toast_1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.SignInWithCode(ctx, clientAt(1), ticket, codeNow(secret)); err != nil {
		t.Fatalf("SignInWithCode = %v", err)
	}
	var ended, signedIn *account.LogEntry
	entries := logSince(t, f.mem, before)
	for i := range entries {
		switch e := &entries[i]; {
		case e.Event.Kind == account.EventUserSessionsRevoked && e.Event.UserID == bob.ID:
			ended = e
		case e.Event.Kind == account.EventSignedIn && e.Event.UserID == alice.ID:
			signedIn = e
		}
	}
	if ended == nil || signedIn == nil {
		t.Fatalf("entries = %+v, want the rule's end of bob's session and alice's signed_in", entries)
	}
	if ended.Detail != account.LogDetailSecondFactorRule || ended.Tag != "" {
		t.Errorf("the rule's end = %+v (detail %q, tag %q), want detail second_factor_rule and no tag", ended.Event, ended.Detail, ended.Tag)
	}
	if signedIn.Tag != "toast_1" || rec.ID() != signedIn.Event.Change {
		t.Errorf("signed_in tag %q, ID() %d; want toast_1 and the sign-in's change %d", signedIn.Tag, rec.ID(), signedIn.Event.Change)
	}
}
