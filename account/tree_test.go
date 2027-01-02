package account_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// treeWorld is a tree of people and keys: root invited sam, who manages people;
// sam's key made kim, whom an owner then let manage people too, and kim invited
// lou. sam also invited pat.
type treeWorld struct {
	*adminWorld
	sam, kim, lou, pat *access.User
	key                minted
}

func newTreeWorld(t *testing.T, policy account.Policy) *treeWorld {
	t.Helper()
	w := &treeWorld{adminWorld: newAdminWorld(t, options{}, policy)}
	ctx := t.Context()
	invited := func(p access.Principal, name string) *access.User {
		t.Helper()
		tok, err := w.f.svc.CreateInvite(ctx, p, account.NewUser{Username: name, Rights: plainRights}, 0, account.DeliverLink)
		if err != nil {
			t.Fatalf("CreateInvite(%s) = %v", name, err)
		}
		in, err := w.f.accept(t, tok.Plaintext)
		if err != nil {
			t.Fatalf("accept(%s) = %v", name, err)
		}
		return in.User
	}
	promoted := func(u *access.User) access.Principal {
		t.Helper()
		if _, err := w.f.svc.UpdateUser(ctx, w.pr, u.ID, account.UserChange{Rights: new(adminRights)}); err != nil {
			t.Fatalf("UpdateUser(%s) = %v", u.Username, err)
		}
		return w.f.sessionPrincipal(t, stored(t, w.f, u.ID), time.Now())
	}
	w.sam = invited(w.pr, "sam@home")
	bySam := promoted(w.sam)
	w.pat = invited(bySam, "pat@home")
	w.key = w.f.mint(t, account.As(bySam), w.sam.ID, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
	var err error
	if w.kim, err = w.f.svc.CreateUser(ctx, account.As(w.key.p), account.NewUser{Username: "kim@home", Rights: plainRights}); err != nil {
		t.Fatalf("CreateUser(kim) = %v", err)
	}
	w.lou = invited(promoted(w.kim), "lou@home")
	return w
}

func (w *treeWorld) all() []int64 { return []int64{w.sam.ID, w.kim.ID, w.lou.ID, w.pat.ID} }

// left is which of the four are still there.
func (w *treeWorld) left(t *testing.T) (names []string) {
	t.Helper()
	for _, u := range []*access.User{w.sam, w.kim, w.lou, w.pat} {
		if stored(t, w.f, u.ID) != nil {
			names = append(names, u.Username)
		}
	}
	return names
}

// TestWayOfAnAccount: every account keeps the whole way it came, each step by what
// it was called then, also once somebody or a key in the middle of it is renamed
// or gone; one that came by itself or by a command on the server has none.
func TestWayOfAnAccount(t *testing.T) {
	t.Parallel()
	w := newTreeWorld(t, nil)
	root, sam := access.Maker{UserID: w.root.ID, Name: "root@home"}, access.Maker{UserID: w.sam.ID, Name: "sam@home"}
	kim, key := access.Maker{UserID: w.kim.ID, Name: "kim@home"}, access.Maker{KeyID: w.key.key.ID, Name: w.key.key.Label}
	want := map[int64][]access.Maker{w.root.ID: nil, w.sam.ID: {root}, w.pat.ID: {root, sam}, w.kim.ID: {root, sam, key}, w.lou.ID: {root, sam, key, kim}}
	check := func(when string, who ...int64) {
		t.Helper()
		for _, id := range who {
			if u := stored(t, w.f, id); u == nil || !slices.Equal(u.MadeBy, want[id]) {
				t.Errorf("%s, %d is %+v, want them to have come by %v", when, id, u, want[id])
			}
		}
	}
	check("at first", w.root.ID, w.sam.ID, w.pat.ID, w.kim.ID, w.lou.ID)
	made, err := w.f.svc.CreateUser(t.Context(), account.OutOfBand("socket"), account.NewUser{Username: "server@home", Rights: plainRights})
	if err != nil || made.MadeBy != nil {
		t.Errorf("an account made on the server = %+v, %v; want nobody to have made it", made, err)
	}
	if err := w.f.svc.RevokeAPIKey(t.Context(), w.f.sessionPrincipal(t, stored(t, w.f, w.sam.ID), time.Now()), w.key.key.ID); err != nil {
		t.Fatalf("RevokeAPIKey = %v", err)
	}
	if err := deleteUser(t.Context(), w.f.svc, w.pr, w.sam.ID); err != nil {
		t.Fatalf("deleting sam = %v", err)
	}
	check("with sam and the key gone", w.pat.ID, w.kim.ID, w.lou.ID)
	if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.lou.ID, account.UserChange{Rights: new(userRights), Username: new("louise@home")}); err != nil {
		t.Fatalf("UpdateUser(lou) = %v", err)
	}
	if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.kim.ID, account.UserChange{Username: new("kimberly@home")}); err != nil {
		t.Fatalf("UpdateUser(kim) = %v", err)
	}
	check("renamed and with other rights", w.lou.ID)
}

// TestDeleteUsersTree: the user's three answers to a deletion are three lists,
// each deleted whole or not at all.
func TestDeleteUsersTree(t *testing.T) {
	t.Parallel()
	everybody := []string{"sam@home", "kim@home", "lou@home", "pat@home"}
	for name, tc := range map[string]struct {
		list func(w *treeWorld) account.Deletion
		by   func(t *testing.T, w *treeWorld) access.Principal // root's session when nil
		want error
		why  string // a PolicyError's Reason
		left []string
		keys int // left
	}{
		"only_this_one":   {list: func(w *treeWorld) account.Deletion { return account.Deletion{Users: []int64{w.sam.ID}} }, left: []string{"kim@home", "lou@home", "pat@home"}},
		"everybody_below": {list: func(w *treeWorld) account.Deletion { return account.Deletion{Users: w.all(), Whole: true} }},
		"the_ticked_ones": {list: func(w *treeWorld) account.Deletion { return account.Deletion{Users: []int64{w.sam.ID, w.lou.ID}} }, left: []string{"kim@home", "pat@home"}},
		"a_key_alone":     {list: func(w *treeWorld) account.Deletion { return account.Deletion{Keys: []int64{w.key.key.ID}} }, left: everybody},
		"a_key_and_below": {list: func(w *treeWorld) account.Deletion {
			return account.Deletion{Users: []int64{w.kim.ID, w.lou.ID}, Keys: []int64{w.key.key.ID}, Whole: true}
		}, left: []string{"sam@home", "pat@home"}},
		"twice_the_same": {list: func(w *treeWorld) account.Deletion {
			return account.Deletion{Users: []int64{w.lou.ID, w.lou.ID, 1 << 50}}
		}, left: []string{"sam@home", "kim@home", "pat@home"}, keys: 1},
		"somebody_joined": {list: func(w *treeWorld) account.Deletion {
			return account.Deletion{Users: []int64{w.sam.ID, w.kim.ID, w.pat.ID}, Whole: true}
		}, want: account.ErrTreeChanged, left: everybody, keys: 1},
		"joined_by_a_key": {list: func(w *treeWorld) account.Deletion { return account.Deletion{Keys: []int64{w.key.key.ID}, Whole: true} }, want: account.ErrTreeChanged, left: everybody, keys: 1},
		"numbers_of_nobody": {list: func(w *treeWorld) account.Deletion {
			return account.Deletion{Users: append(w.all(), 0, -1), Keys: []int64{0}, Whole: true}
		}},
		"nobody": {list: func(*treeWorld) account.Deletion { return account.Deletion{Whole: true} }, want: account.ErrNoChange, left: everybody, keys: 1},
		"gone_already": {list: func(*treeWorld) account.Deletion {
			return account.Deletion{Users: []int64{1 << 50}, Keys: []int64{1 << 51}}
		}, want: account.ErrNotFound, left: everybody, keys: 1},
		"with_oneself": {list: func(w *treeWorld) account.Deletion {
			return account.Deletion{Users: []int64{w.pat.ID, w.root.ID}, Keys: []int64{w.key.key.ID}}
		}, why: account.ReasonSelfDelete, left: everybody, keys: 1},
		"by_no_owner": {list: func(w *treeWorld) account.Deletion { return account.Deletion{Users: []int64{w.lou.ID, w.kim.ID}} }, by: func(t *testing.T, w *treeWorld) access.Principal {
			return w.f.sessionPrincipal(t, stored(t, w.f, w.sam.ID), time.Now())
		}, why: account.ReasonAdminTarget, left: everybody, keys: 1},
		"refused_before_joined": {
			list: func(w *treeWorld) account.Deletion { return account.Deletion{Users: []int64{w.kim.ID}, Whole: true} },
			by: func(t *testing.T, w *treeWorld) access.Principal {
				return w.f.sessionPrincipal(t, stored(t, w.f, w.sam.ID), time.Now())
			},
			why: account.ReasonAdminTarget, left: everybody, keys: 1,
		},
		"an_owner_with_it": {list: func(w *treeWorld) account.Deletion { return account.Deletion{Users: []int64{w.lou.ID, w.kim.ID}} }, by: func(t *testing.T, w *treeWorld) access.Principal {
			owner := stored(t, w.f, w.kim.ID)
			owner.Owner = true
			if err := w.f.mem.UpdateUser(t.Context(), owner); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			return w.pr
		}, why: account.ReasonOwnerAlone, left: everybody, keys: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newTreeWorld(t, nil)
			p := w.pr
			if tc.by != nil {
				p = tc.by(t, w)
			}
			mark := logOf(t, w.f.mem)
			gone, err := w.f.svc.DeleteUsers(t.Context(), p, tc.list(w))
			refused := tc.want != nil || tc.why != ""
			if refused && (tc.want != nil && !errors.Is(err, tc.want) || reason(err) != tc.why) || !refused && err != nil {
				t.Fatalf("DeleteUsers = %+v, %v; want %v %s", gone, err, tc.want, tc.why)
			}
			if got := w.left(t); !slices.Equal(got, tc.left) {
				t.Errorf("left are %v, want %v", got, tc.left)
			}
			if n := len(keysOf(t, w.f.mem, w.sam.ID)); n != tc.keys {
				t.Errorf("%d keys left, want %d", n, tc.keys)
			}
			logged := map[account.EventKind]int{}
			for _, e := range logSince(t, w.f.mem, mark) {
				logged[e.Event.Kind]++
			}
			if refused && (len(logged) != 0 || len(gone.Users)+len(gone.Keys) != 0) || !refused && (logged[account.EventUserDeleted] != 4-len(tc.left) || logged[account.EventKeyRevoked] != 1-tc.keys || len(gone.Users) != 4-len(tc.left)) {
				t.Errorf("answered %+v and logged %v, want one entry for each of the deleted", gone, logged)
			}
		})
	}
}

// twoLeft keeps two people beside the owner, whatever one call deletes.
type twoLeft struct{ account.RightsPolicy }

func (p twoLeft) Authorize(ctx context.Context, d account.Decision) error {
	if d.Op == account.OpDeleteUser && len(d.Users) <= 4 {
		return &account.PolicyError{Op: d.Op, Reason: "two_stay"}
	}
	return p.RightsPolicy.Authorize(ctx, d)
}

// TestDeleteUsersAsksOneAfterTheOther: a Policy that keeps some people sees the
// ones before in the list as gone, and its refusal takes everything back.
func TestDeleteUsersAsksOneAfterTheOther(t *testing.T) {
	t.Parallel()
	w := newTreeWorld(t, twoLeft{}) // root, alice and the four
	if _, err := w.f.svc.DeleteUsers(t.Context(), w.pr, account.Deletion{Users: w.all()}); reason(err) != "two_stay" {
		t.Errorf("deleting four of six = %v, want the Policy's refusal", err)
	}
	if got := w.left(t); len(got) != 4 {
		t.Errorf("after the refusal %v are left, want all four", got)
	}
	if gone, err := w.f.svc.DeleteUsers(t.Context(), w.pr, account.Deletion{Users: []int64{w.lou.ID, w.pat.ID}}); err != nil || len(gone.Users) != 2 {
		t.Errorf("deleting two of six = %+v, %v; want both gone", gone, err)
	}
}

// TestDeleteUsersBesideAnAcceptance: an invitation accepted while its giver's
// whole tree is deleted either comes too late or stops the deletion. Nobody is
// left whose giver went with everybody below them.
func TestDeleteUsersBesideAnAcceptance(t *testing.T) {
	t.Parallel()
	for range 20 {
		w := newTreeWorld(t, nil)
		tok, err := w.f.svc.CreateInvite(t.Context(), w.f.sessionPrincipal(t, stored(t, w.f, w.sam.ID), time.Now()), account.NewUser{Username: "late@home", Rights: plainRights}, 0, account.DeliverLink)
		if err != nil {
			t.Fatalf("CreateInvite = %v", err)
		}
		var (
			wg             sync.WaitGroup
			accept, delete error
		)
		wg.Go(func() { _, accept = w.f.accept(t, tok.Plaintext) })
		wg.Go(func() {
			_, delete = w.f.svc.DeleteUsers(t.Context(), w.pr, account.Deletion{Users: w.all(), Whole: true})
		})
		wg.Wait()
		switch {
		case accept == nil && errors.Is(delete, account.ErrTreeChanged) && len(w.left(t)) == 4:
		case errors.Is(accept, access.ErrTokenInvalid) && delete == nil && len(w.left(t)) == 0:
		default:
			t.Fatalf("the acceptance = %v, the deletion = %v, left %v; want one of the two", accept, delete, w.left(t))
		}
	}
}

// anybodyGoes refuses no deletion.
type anybodyGoes struct{ account.RightsPolicy }

func (p anybodyGoes) Authorize(ctx context.Context, d account.Decision) error {
	if d.Op == account.OpDeleteUser {
		return nil
	}
	return p.RightsPolicy.Authorize(ctx, d)
}

// TestDeleteUsersKeepsWhoAsks: under no Policy does a list go on in the name of
// somebody it has just deleted.
func TestDeleteUsersKeepsWhoAsks(t *testing.T) {
	t.Parallel()
	w := newTreeWorld(t, anybodyGoes{})
	mustOwner(t, w.f.mem, "second@home") // so that root is not the last one
	for name, tc := range map[string]struct {
		who *access.User
		why string
	}{"an_owner": {w.root, account.ReasonOwnerAlone}, "a_manager": {w.sam, account.ReasonAdminTarget}} {
		p := w.f.sessionPrincipal(t, stored(t, w.f, tc.who.ID), time.Now())
		if _, err := w.f.svc.DeleteUsers(t.Context(), p, account.Deletion{Users: []int64{tc.who.ID, w.pat.ID}}); reason(err) != tc.why || len(w.left(t)) != 4 {
			t.Errorf("%s deleting themselves and pat = %v, left %v; want %s and all four", name, err, w.left(t), tc.why)
		}
	}
}

// TestDeleteUsersFindsTheFirstOfALongWay: a way has no longest length.
func TestDeleteUsersFindsTheFirstOfALongWay(t *testing.T) {
	t.Parallel()
	w := newTreeWorld(t, nil)
	way := steps(w.pat.ID)
	for i := range int64(150) {
		way = append(way, access.Maker{UserID: 1<<40 + i})
	}
	if err := w.f.mem.CreateUser(t.Context(), &access.User{Username: "far@home", Enabled: true, WebAuthnHandle: access.GenerateWebAuthnHandle(), MadeBy: way}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := w.f.svc.DeleteUsers(t.Context(), w.pr, account.Deletion{Users: []int64{w.pat.ID}, Whole: true}); !errors.Is(err, account.ErrTreeChanged) {
		t.Errorf("deleting pat's whole tree = %v, want ErrTreeChanged for the one 150 steps below", err)
	}
}

// TestInviteOfSomebodySwitchedOff: an invitation whose giver is off lets nobody
// in, also where a store still has it.
func TestInviteOfSomebodySwitchedOff(t *testing.T) {
	t.Parallel()
	w := newTreeWorld(t, nil)
	sam := stored(t, w.f, w.sam.ID)
	tok, err := w.f.svc.CreateInvite(t.Context(), w.f.sessionPrincipal(t, sam, time.Now()), account.NewUser{Username: "late@home", Rights: plainRights}, 0, account.DeliverLink)
	if err != nil {
		t.Fatalf("CreateInvite = %v", err)
	}
	sam.Enabled = false
	if err := w.f.mem.UpdateUser(t.Context(), sam); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	if _, err := w.f.accept(t, tok.Plaintext); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the invite of somebody switched off = %v, want ErrTokenInvalid", err)
	}
}

// TestDeleteUsersTwiceAtOnce: two lists with somebody in both delete everybody on
// them once.
func TestDeleteUsersTwiceAtOnce(t *testing.T) {
	t.Parallel()
	for range 10 {
		w := newTreeWorld(t, nil)
		mark := logOf(t, w.f.mem)
		var (
			wg   sync.WaitGroup
			errs [2]error
		)
		for i, list := range [][]int64{{w.sam.ID, w.kim.ID}, {w.kim.ID, w.lou.ID}} {
			wg.Go(func() { _, errs[i] = w.f.svc.DeleteUsers(t.Context(), w.pr, account.Deletion{Users: list}) })
		}
		wg.Wait()
		deleted := map[int64]int{}
		for _, e := range logSince(t, w.f.mem, mark) {
			if e.Event.Kind == account.EventUserDeleted {
				deleted[e.Event.UserID]++
			}
		}
		if err := errors.Join(errs[:]...); err != nil || len(deleted) != 3 || deleted[w.kim.ID] != 1 || !slices.Equal(w.left(t), []string{"pat@home"}) {
			t.Fatalf("two lists at once = %v, logged %v, left %v; want sam, kim and lou gone, each once", err, deleted, w.left(t))
		}
	}
}
