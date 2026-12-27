package account_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// denialWorld is a fixture under policy (the default when nil) and rules,
// over a faultStore, whose IdP signs in an identity whose groups claim
// holds only "guests"; holder is the account a test signs in or links:
// the owner in a single-user app, else alice beside the owner. state
// "linked" links the identity to holder, "disabled" also disables holder,
// and "unlinked" leaves it unlinked.
type denialWorld struct {
	*oidcFixture
	fs     *faultStore
	holder *access.User
	linked bool
}

func newDenialWorld(t *testing.T, policy account.Policy, rules func() account.Rules, state string) *denialWorld {
	t.Helper()
	fs := newFaultStore()
	f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: []string{"guests"}}), pwOptions{store: fs, rules: rules, edit: func(c *account.Config) {
		if policy != nil {
			c.Policy = policy
		}
	}})
	holder := mustOwner(t, f.mem, "owner")
	if policy == nil {
		holder = passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	}
	w := &denialWorld{oidcFixture: f, fs: fs, holder: holder}
	if state == "unlinked" {
		return w
	}
	linkIdentity(t, f.mem, holder, f.rig.identity())
	if state == "disabled" {
		holder.Enabled = false
		if err := f.mem.UpdateUser(t.Context(), holder); err != nil {
			t.Fatalf("UpdateUser(disable): %v", err)
		}
	}
	w.holder, w.linked = storedUser(t, f.mem, holder.ID), true
	return w
}

// linkedID is the user the identity is linked to, 0 when none is.
func (w *denialWorld) linkedID() int64 {
	if !w.linked {
		return 0
	}
	return w.holder.ID
}

// denied fails unless err is ErrNotAdmitted and the store holds exactly one
// oidc_not_admitted entry, naming userID.
func (w *denialWorld) denied(t *testing.T, what string, err error, userID int64) {
	t.Helper()
	if !errors.Is(err, account.ErrNotAdmitted) {
		t.Errorf("%s = %v, want ErrNotAdmitted", what, err)
	}
	var got []account.Event
	for _, e := range logOf(t, w.mem) {
		if e.Event.Kind == account.EventOIDCNotAdmitted {
			got = append(got, e.Event)
		}
	}
	if len(got) != 1 || got[0].UserID != userID {
		t.Errorf("%s stored oidc_not_admitted entries %+v, want one naming user %d", what, got, userID)
	}
}

// readNames are the store calls fs recorded, by name.
func readNames(fs *faultStore) []string {
	var names []string
	for _, c := range fs.recorded() {
		names = append(names, c.name)
	}
	return names
}

// TestAdmissionDenialOneAnswer: OWASP Authentication Cheat Sheet,
// "Authentication and Error Messages", a refusal answers the same whatever
// the store holds about the account. An identity the admission rule
// refuses gets ErrNotAdmitted (auth_forbidden, not_admitted) at every
// callback intent, linked, unlinked or linked to a disabled account, in a
// multi-user and a single-user app, with the same store calls, and one
// stored oidc_not_admitted entry, naming the account only when the identity
// is linked to one (a link or a step-up names the session's own user).
func TestAdmissionDenialOneAnswer(t *testing.T) {
	t.Parallel()
	staff := rulesWith(staffAdmission)
	states := []string{"linked", "unlinked", "disabled"}
	for mode, policy := range map[string]account.Policy{"multi_user": nil, "single_user": account.SingleOwnerPolicy{}} {
		t.Run(mode+"/sign_in", func(t *testing.T) {
			t.Parallel()
			var calls [][]string
			for _, state := range states {
				w := newDenialWorld(t, policy, staff, state)
				cb := w.signInFlow(t)
				w.fs.resetRecord()
				out, err := w.complete(t, localClient, cb)
				if out.Kind != 0 {
					t.Errorf("%s sign-in answered %+v, want no outcome", state, out)
				}
				w.denied(t, state+" sign-in", err, w.linkedID())
				if n := len(sessionsOf(t, w.mem, w.holder.ID)); n != 0 {
					t.Errorf("%s sign-in left %d sessions, want none", state, n)
				}
				calls = append(calls, readNames(w.fs))
			}
			for i, c := range calls[1:] {
				if !slices.Equal(calls[0], c) {
					t.Errorf("the %s sign-in's store calls %v differ from the %s one's %v", states[i+1], c, states[0], calls[0])
				}
			}
		})
		t.Run(mode+"/link", func(t *testing.T) {
			t.Parallel()
			w := newDenialWorld(t, policy, staff, "unlinked")
			p, _ := w.signedInVia(t, w.holder, access.MethodPassword)
			_, err := w.complete(t, localClient, w.sessionFlow(t, startLink, p))
			w.denied(t, "a link", err, w.holder.ID)
			requireUnlinked(t, w.oidcFixture, w.holder)
		})
		t.Run(mode+"/step_up", func(t *testing.T) {
			t.Parallel()
			w := newDenialWorld(t, policy, staff, "linked")
			p, _ := w.signedInVia(t, w.holder, access.MethodPassword)
			_, err := w.complete(t, localClient, w.sessionFlow(t, startStepUp, p))
			w.denied(t, "a step-up", err, w.holder.ID)
		})
	}
	t.Run("multi_user/invite", func(t *testing.T) {
		t.Parallel()
		for _, state := range states {
			w := newDenialWorld(t, nil, staff, state)
			token := storeInvite(t, w.mem, access.RoleUser, nil)
			_, err := w.complete(t, localClient, w.rig.inviteFlow(t, w.svc, token))
			w.denied(t, state+" invite", err, w.linkedID())
			if !inviteUsable(t, w.mem, token) {
				t.Errorf("a refused %s invite acceptance spent the invite", state)
			}
		}
	})
	t.Run("multi_user/confirm", func(t *testing.T) {
		t.Parallel()
		live := newLiveRules(account.Rules{SecondFactorOptional: true})
		w := newDenialWorld(t, nil, live.get, "unlinked")
		cookie := notLinked(t, w.svc, localClient, w.signInFlow(t))
		live.set(staff())
		_, err := w.complete(t, localClient, w.rig.confirmFlow(t, w.svc, cookie))
		w.denied(t, "a confirm", err, 0)
	})
}
