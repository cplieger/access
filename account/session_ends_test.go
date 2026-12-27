package account_test

import (
	"context"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// keptBy answers, from a call's entries, the session an account-wide end
// keeps.
type keptBy func(entries []account.LogEntry) string

// keepsActing is the acting session, which a password set or change
// rotates in place.
func keepsActing(entries []account.LogEntry) string { return entries[0].Event.Actor.SessionID }

// keepsCreated is the session the call's sign-in created.
func keepsCreated(entries []account.LogEntry) string {
	for i := range entries {
		if entries[i].Event.Kind == account.EventSignedIn {
			return entries[i].Event.SessionIDs[0]
		}
	}
	return "no signed_in entry"
}

func keepsNone([]account.LogEntry) string { return "" }

// accountWideEnds is every catalogue call that ends every session of its
// account but one, with the session it keeps (docs/security-log.md
// "Ends of sessions").
var accountWideEnds = map[string]keptBy{
	"RevokeOtherSessions":            keepsActing,
	"SetPassword":                    keepsActing,
	"SetPassword_first":              keepsActing,
	"SetPassword_ends_a_lock":        keepsActing,
	"PendingTOTPFinish":              keepsNone,
	"PendingPasskeyFinish":           keepsNone,
	"ResetSecondFactor":              keepsNone,
	"SetTemporaryPassword":           keepsNone,
	"AdminUnlinkOIDC":                keepsNone,
	"AdminRelinkOIDC":                keepsNone,
	"UpdateUser":                     keepsNone,
	"UpdateUser_role":                keepsNone,
	"UpdateUser_disable_lowers_role": keepsNone,
	"DeleteUser":                     keepsNone,
	"OIDCFinish_role_synced":         keepsCreated,
}

// endFree are the kinds that no longer carry the sessions their change
// ended: the change's user_sessions_revoked does.
var endFree = []account.EventKind{account.EventRoleChanged, account.EventUserDisabled, account.EventRoleSynced, account.EventUserDeleted}

// TestEveryEndOfSessionsIsOneEntry: an operation that ends every session
// of an account but the one it keeps writes exactly one
// user_sessions_revoked marked AccountWide, naming that kept session and
// the sessions it ended, and writes it even when no other session was
// live; role_changed, user_disabled, role_synced and user_deleted carry no
// SessionIDs.
func TestEveryEndOfSessionsIsOneEntry(t *testing.T) {
	t.Parallel()
	ops := map[string]operation{}
	for _, op := range slices.Concat(operations(), stateVariants(), leadVariants()) {
		ops[op.name] = op
	}
	for name, kept := range accountWideEnds {
		op, ok := ops[name]
		if !ok {
			t.Errorf("no catalogue operation %s", name)
			continue
		}
		for _, live := range []bool{true, false} {
			// SetPassword_first's account holds only the acting session.
			if !live && name == "SetPassword_first" {
				continue
			}
			variant := map[bool]string{true: "/others_live", false: "/none_live"}[live]
			t.Run(name+variant, func(t *testing.T) {
				t.Parallel()
				w := newOpWorld(t, worldOptions{empty: op.empty, rules: op.rules})
				p := w.actorFor(t, op.class)
				call := op.prep(t, w, p)
				if live {
					giveEverySession(t, w)
				} else {
					dropEverySession(t, w, p.SessionID)
				}
				held := sessionsByUser(t, w)
				before := logOf(t, w.mem)
				if err := call.run(t.Context()); err != nil {
					t.Fatalf("%s = %v", name, err)
				}
				entries := logSince(t, w.mem, before)
				ends := entriesOf(entries, account.EventUserSessionsRevoked)
				if len(ends) != 1 {
					t.Fatalf("%s wrote %d user_sessions_revoked entries, want 1 (entries %v)", name, len(ends), entryKinds(changesOf(t, entries)))
				}
				ev := ends[0].Event
				want := slices.DeleteFunc(slices.Clone(held[ev.UserID]), func(id string) bool { return id == ev.KeptSessionID })
				switch {
				case !ev.AccountWide:
					t.Errorf("%s's end is not AccountWide", name)
				case ev.KeptSessionID != kept(entries):
					t.Errorf("%s's end kept %q, want %q", name, ev.KeptSessionID, kept(entries))
				case !slices.Equal(ev.SessionIDs, want):
					t.Errorf("%s's end names %v, want %v", name, ev.SessionIDs, want)
				case !live && len(ev.SessionIDs) != 0:
					t.Errorf("%s with no other session live names %v, want none", name, ev.SessionIDs)
				}
				for _, e := range entries {
					if slices.Contains(endFree, e.Event.Kind) && e.Event.SessionIDs != nil {
						t.Errorf("%s's %s carries SessionIDs %v, want none", name, e.Event.Kind, e.Event.SessionIDs)
					}
				}
			})
		}
	}
}

// TestPartialEndsNeverAccountWide: across every catalogue call, a
// user_sessions_revoked that is not account-wide lists the sessions it
// ended and keeps none, the holder's own UnlinkOIDC ends no session, and
// only the account-wide operations write one marked AccountWide.
func TestPartialEndsNeverAccountWide(t *testing.T) {
	t.Parallel()
	for _, op := range slices.Concat(operations(), stateVariants(), leadVariants()) {
		if op.readOnly {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{empty: op.empty, rules: op.rules})
			call := op.prep(t, w, w.actorFor(t, op.class))
			giveEverySession(t, w)
			before := logOf(t, w.mem)
			if err := call.run(t.Context()); err != nil {
				t.Fatalf("%s = %v", op.name, err)
			}
			_, wide := accountWideEnds[op.name]
			for _, e := range entriesOf(logSince(t, w.mem, before), account.EventUserSessionsRevoked) {
				ev := e.Event
				switch {
				case op.name == "UnlinkOIDC":
					t.Errorf("the holder's own unlink ended sessions %v, want none", ev.SessionIDs)
				case ev.AccountWide && !wide:
					t.Errorf("%s wrote an AccountWide end, want only a partial one", op.name)
				case !ev.AccountWide && (len(ev.SessionIDs) == 0 || ev.KeptSessionID != ""):
					t.Errorf("%s's partial end = %+v, want the sessions it ended and no kept session", op.name, ev)
				}
			}
		})
	}
}

// TestDeleteUserChange: a deletion's change is user_deleted carrying the
// actor, then the account-wide end keeping no session, then one
// key_revoked per key.
func TestDeleteUserChange(t *testing.T) {
	t.Parallel()
	w := newOpWorld(t, worldOptions{})
	p := w.actorFor(t, classManageUsers)
	target := w.user(t)
	keys := []int64{w.storedKey(t, target).ID, w.storedKey(t, target).ID}
	slices.Sort(keys)
	giveEverySession(t, w)
	giveEverySession(t, w)
	held := sessionsByUser(t, w)[target.ID]
	before := logOf(t, w.mem)
	if err := w.svc.DeleteUser(t.Context(), p, target.ID); err != nil {
		t.Fatalf("DeleteUser = %v", err)
	}
	changes := changesOf(t, logSince(t, w.mem, before))
	if len(changes) != 1 || len(changes[0]) != 2+len(keys) {
		t.Fatalf("DeleteUser committed %v, want one change of user_deleted, the end and %d key_revoked", entryKinds(changes), len(keys))
	}
	c := changes[0]
	actor := actorOf(p)
	if ev := c[0].Event; ev.Kind != account.EventUserDeleted || ev.Actor != actor || ev.SessionIDs != nil {
		t.Errorf("the change's lead = %+v, want user_deleted by %+v with no SessionIDs", ev, actor)
	}
	if ev := c[1].Event; ev.Kind != account.EventUserSessionsRevoked || !ev.AccountWide || ev.KeptSessionID != "" || !slices.Equal(ev.SessionIDs, held) || ev.Actor != actor {
		t.Errorf("the change's second entry = %+v, want the account-wide end of %v keeping none", ev, held)
	}
	for i, id := range keys {
		if ev := c[2+i].Event; ev.Kind != account.EventKeyRevoked || ev.KeyID != id || ev.UserID != target.ID {
			t.Errorf("entry %d = %+v, want key_revoked of key %d", 2+i, ev, id)
		}
	}
}

// giveEverySession stores one more live session for every account.
func giveEverySession(t *testing.T, w *opWorld) {
	t.Helper()
	users, err := w.mem.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	for i := range users {
		sess := liveSession(t, &users[i])
		_, sess.TokenHash = access.GenerateSessionToken()
		if err := w.mem.CreateSession(t.Context(), &sess); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
	}
}

// dropEverySession deletes every session but kept.
func dropEverySession(t *testing.T, w *opWorld, kept string) {
	t.Helper()
	users, err := w.mem.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	for i := range users {
		if _, err := w.mem.DeleteUserSessions(context.WithoutCancel(t.Context()), users[i].ID, kept); err != nil {
			t.Fatalf("DeleteUserSessions: %v", err)
		}
	}
}

// sessionsByUser is every account's stored session IDs, sorted.
func sessionsByUser(t *testing.T, w *opWorld) map[int64][]string {
	t.Helper()
	users, err := w.mem.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	out := map[int64][]string{}
	for i := range users {
		for _, s := range sessionsOf(t, w.mem, users[i].ID) {
			out[users[i].ID] = append(out[users[i].ID], s.ID)
		}
		slices.Sort(out[users[i].ID])
	}
	return out
}

// entriesOf is the entries of kind, in order.
func entriesOf(entries []account.LogEntry, kind account.EventKind) []account.LogEntry {
	var out []account.LogEntry
	for i := range entries {
		if entries[i].Event.Kind == kind {
			out = append(out, entries[i])
		}
	}
	return out
}
