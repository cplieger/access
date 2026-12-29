package account_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// key mints a root key of root's from its session with rights, then
// replaces pr with a fresh session, since the mint rotated it.
func (w *adminWorld) key(t *testing.T, in account.NewKey) minted {
	t.Helper()
	m := w.f.mint(t, account.As(w.pr), w.root.ID, in)
	w.pr = w.f.sessionPrincipal(t, w.root, time.Now())
	return m
}

func userIDs(rows []account.ListedUser) []int64 {
	ids := make([]int64, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.User.ID)
	}
	return ids
}

func TestKeyManagesUsers(t *testing.T) {
	t.Parallel()
	w := newAdminWorld(t, options{}, account.RightsPolicy{})
	k := w.key(t, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
	ctx := t.Context()
	u1, err := w.f.svc.CreateUser(ctx, account.As(k.p), account.NewUser{Username: "Una@home", Rights: plainRights})
	if err != nil || u1.May(access.RightUsers) || u1.Username != "una@home" {
		t.Fatalf("CreateUser from the key = %+v, %v; want a plain user una", u1, err)
	}
	created := eventsOf(w.f.events, account.EventUserCreated)
	if len(created) != 1 || created[0].Actor.KeyID != k.key.ID || created[0].UserID != u1.ID {
		t.Errorf("EventUserCreated = %+v, want one naming the key", created)
	}
	if _, err := w.f.svc.CreateUser(ctx, account.As(k.p), account.NewUser{Username: "two words", Rights: plainRights}); !errors.As(err, new(*account.UsernameError)) {
		t.Errorf("an invalid name from the key = %v, want *UsernameError", err)
	}
	u2, err := w.f.svc.CreateUser(ctx, account.As(k.p), account.NewUser{Username: "victor@home", Rights: plainRights})
	if err != nil {
		t.Fatalf("CreateUser(victor) = %v", err)
	}
	if got, err := w.f.svc.UpdateUser(ctx, k.p, u1.ID, account.UserChange{Enabled: new(false)}); err != nil || got.Enabled {
		t.Errorf("UpdateUser from the key = %+v, %v; want una disabled", got, err)
	}
	if err := deleteUser(ctx, w.f.svc, k.p, u2.ID); err != nil {
		t.Errorf("DeleteUser from the key = %v", err)
	}
	if _, err := w.f.svc.CreateInvite(ctx, k.p, account.NewUser{Username: "invitee@home", Rights: plainRights}, 0); err != nil {
		t.Errorf("CreateInvite from the key = %v", err)
	}
	if err := w.f.svc.RevokeAPIKey(ctx, w.pr, k.key.ID); err != nil {
		t.Fatalf("RevokeAPIKey = %v", err)
	}
	if got := stored(t, w.f, u1.ID).MadeBy; !slices.Equal(got, steps(w.root.ID, k.key.ID)) {
		t.Errorf("una came by %v after the revocation, want root and the key", got)
	}
	t.Run("single_owner", func(t *testing.T) {
		g := newAdminWorld(t, options{}, account.SingleOwnerPolicy{})
		gk := g.key(t, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
		if _, err := g.f.svc.CreateUser(t.Context(), account.As(gk.p), account.NewUser{Username: "second@home", Rights: plainRights}); !errors.Is(err, account.ErrPolicyRefused) {
			t.Errorf("CreateUser from the owner's key under SingleOwnerPolicy = %v, want ErrPolicyRefused", err)
		}
	})
}

// allowAll is a Policy that allows every decision.
type allowAll struct{}

func (allowAll) SingleUser() bool { return false }

func (allowAll) Authorize(context.Context, account.Decision) error { return nil }

// refuseAll is a Policy that refuses every decision.
type refuseAll struct{}

func (refuseAll) SingleUser() bool { return false }

func (refuseAll) Authorize(_ context.Context, d account.Decision) error {
	return &account.PolicyError{Op: d.Op, Reason: "refuse_all"}
}

func TestKeyNoAdminTarget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		policy account.Policy
		name   string
		rights []string
	}{
		{name: "rights_policy", policy: account.RightsPolicy{}, rights: usersKey},
		{name: "allow_all", policy: allowAll{}, rights: usersKey},
		{name: "owner_of_the_key", policy: allowAll{}, rights: onlyUsers},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newAdminWorld(t, options{}, tc.policy)
			k := w.key(t, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
			high := mustUser(t, w.f.mem, "high", tc.rights)
			off := mustUser(t, w.f.mem, "off", tc.rights)
			off.Enabled = false
			if err := w.f.mem.UpdateUser(t.Context(), off); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			ctx := t.Context()
			ops := map[string]func() error{
				"CreateUser": func() error {
					_, err := w.f.svc.CreateUser(ctx, account.As(k.p), account.NewUser{Username: "made@home", Rights: tc.rights})
					return err
				},
				"UpdateUser_promote": func() error {
					_, err := w.f.svc.UpdateUser(ctx, k.p, w.alice.ID, account.UserChange{Rights: new(tc.rights)})
					return err
				},
				"UpdateUser_demote": func() error {
					_, err := w.f.svc.UpdateUser(ctx, k.p, high.ID, account.UserChange{Rights: new(plainRights)})
					return err
				},
				"UpdateUser_disable": func() error {
					_, err := w.f.svc.UpdateUser(ctx, k.p, high.ID, account.UserChange{Enabled: new(false)})
					return err
				},
				"UpdateUser_enable": func() error {
					_, err := w.f.svc.UpdateUser(ctx, k.p, off.ID, account.UserChange{Enabled: new(true)})
					return err
				},
				"DeleteUsers": func() error { return deleteUser(ctx, w.f.svc, k.p, high.ID) },
				"CreateInvite": func() error {
					_, err := w.f.svc.CreateInvite(ctx, k.p, account.NewUser{Username: "invitee@home", Rights: tc.rights}, 0)
					return err
				},
			}
			wantOp := map[string]account.Operation{
				"CreateUser": account.OpCreateUser, "UpdateUser_promote": account.OpSetRights, "UpdateUser_demote": account.OpSetRights,
				"UpdateUser_disable": account.OpSetEnabled, "UpdateUser_enable": account.OpSetEnabled,
				"DeleteUsers": account.OpDeleteUser, "CreateInvite": account.OpInvite,
			}
			for name, op := range ops {
				w.fs.resetRecord()
				events := len(w.f.events.all())
				err := op()
				want := account.ReasonAdminTarget
				if name == "CreateUser" || name == "CreateInvite" || name == "UpdateUser_promote" {
					want = account.ReasonNotOwner // giving users is an owner's
				}
				if reason(err) != want {
					t.Errorf("%s = %v, want %s", name, err, want)
				}
				if pe, ok := errors.AsType[*account.PolicyError](err); !ok || pe.Op != wantOp[name] {
					t.Errorf("%s = %v, want a PolicyError naming %s", name, err, wantOp[name])
				}
				if ws := writesOf(w.fs); len(ws) != 0 {
					t.Errorf("%s wrote %v", name, ws)
				}
				if n := len(w.f.events.all()); n != events {
					t.Errorf("%s emitted %d events", name, n-events)
				}
			}
			if u := stored(t, w.f, high.ID); u == nil || !slices.Equal(u.Rights, tc.rights) || !u.Enabled {
				t.Errorf("high changed: %+v", u)
			}
			ok := map[string]func() error{
				"CreateUser": func() error {
					_, err := w.f.svc.CreateUser(ctx, account.As(k.p), account.NewUser{Username: "plain@home", Rights: plainRights})
					return err
				},
				"UpdateUser": func() error {
					_, err := w.f.svc.UpdateUser(ctx, k.p, w.alice.ID, account.UserChange{Rights: new(userRights), Enabled: new(false)})
					return err
				},
				"CreateInvite": func() error {
					_, err := w.f.svc.CreateInvite(ctx, k.p, account.NewUser{Username: "invitee@home", Rights: plainRights}, 0)
					return err
				},
				"DeleteUsers": func() error { return deleteUser(ctx, w.f.svc, k.p, w.alice.ID) },
			}
			for _, name := range []string{"CreateUser", "UpdateUser", "CreateInvite", "DeleteUsers"} {
				if err := ok[name](); err != nil {
					t.Errorf("%s on a user without users = %v, want nil", name, err)
				}
			}
		})
	}
	t.Run("policy_first", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			policy         account.Policy
			name           string
			existing, gone string
		}{
			{name: "refused", policy: refuseAll{}, existing: "refuse_all", gone: "refuse_all"},
			{name: "allowed", policy: allowAll{}, existing: "admin_target", gone: ""},
		} {
			w := newAdminWorld(t, options{}, account.RightsPolicy{})
			k := w.key(t, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
			high := mustUser(t, w.f.mem, "high", adminRights)
			cfg := otherProcess(t, w.f.cfg)
			cfg.Policy = tc.policy
			svc, err := account.New(t.Context(), cfg)
			if err != nil {
				t.Fatalf("account.New: %v", err)
			}
			t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
			for name, op := range map[string]func(id int64) error{
				"UpdateUser": func(id int64) error {
					_, err := svc.UpdateUser(t.Context(), k.p, id, account.UserChange{Enabled: new(false)})
					return err
				},
				"DeleteUsers": func(id int64) error { return deleteUser(t.Context(), svc, k.p, id) },
			} {
				existing, gone := op(high.ID), op(9999)
				if reason(existing) != tc.existing || reason(gone) != tc.gone {
					t.Errorf("%s/%s: existing admin = %v, missing = %v; want %q and %q", tc.name, name, existing, gone, tc.existing, tc.gone)
				}
				if tc.gone == "" && !errors.Is(gone, account.ErrNotFound) {
					t.Errorf("%s/%s: missing ID allowed = %v, want ErrNotFound", tc.name, name, gone)
				}
			}
		}
	})
}

func TestKeyChainStaysUser(t *testing.T) {
	t.Parallel()
	for _, mayMint := range []bool{true, false} {
		rights := userRights
		if !mayMint {
			rights = []string{"read"}
		}
		w := newAdminWorld(t, options{}, nil)
		k := w.key(t, account.NewKey{Label: uniqueLabel(), Rights: adminRights})
		u, err := w.f.svc.CreateUser(t.Context(), account.As(k.p), account.NewUser{Username: "uma@home", Rights: rights})
		if err != nil {
			t.Fatalf("CreateUser from the key = %v", err)
		}
		givePassword(t, w.f.mem, w.f.cfg.Hasher, u, goodPassword)
		in, err := completed(w.f.svc.PasswordLogin(t.Context(), localClient, account.Credentials{Username: "uma@home", Password: access.NewSecret(goodPassword)}))
		if err != nil {
			t.Fatalf("PasswordLogin(uma) = %v", err)
		}
		up, err := w.f.authenticate(t.Context(), in.Token)
		if err != nil {
			t.Fatalf("Authenticate(uma) = %v", err)
		}
		created, err := w.f.svc.CreateAPIKey(t.Context(), account.As(up), u.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
		if !mayMint {
			if reason(err) != account.ReasonRightRequired {
				t.Errorf("uma's mint without api_keys = %v, want right_required", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("uma's mint = %v", err)
		}
		if created.Key.UserID != u.ID || !slices.Equal(created.Key.LineageIDs, []int64{created.Key.ID}) {
			t.Errorf("uma's key = %+v, want owned by uma with its own ID as path", created.Key)
		}
		up, err = w.f.authenticate(t.Context(), created.Issued.Token)
		if err != nil {
			t.Fatalf("Authenticate(uma rotated) = %v", err)
		}
		if _, err := w.f.svc.CreateAPIKey(t.Context(), account.As(up), u.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{access.RightUsers}}); reason(err) != account.ReasonRightNotHeld {
			t.Errorf("uma minting users = %v, want right_not_held", err)
		}
		k2, err := w.f.bearer(t, created.Plaintext)
		if err != nil {
			t.Fatalf("Authenticate(K2) = %v", err)
		}
		refusals := map[string]error{}
		_, refusals["Users"] = w.f.svc.Users(t.Context(), k2)
		_, refusals["CreateUser"] = w.f.svc.CreateUser(t.Context(), account.As(k2), account.NewUser{Username: "more@home", Rights: plainRights})
		_, refusals["UpdateUser"] = w.f.svc.UpdateUser(t.Context(), k2, w.alice.ID, account.UserChange{Enabled: new(false)})
		refusals["RevokeAnyAPIKey"] = w.f.svc.RevokeAnyAPIKey(t.Context(), account.As(k2), k.key.ID)
		refusals["RequireKeyRight"] = w.f.svc.RequireKeyRight(k2, access.RightUsers)
		for name, err := range refusals {
			if !errors.Is(err, account.ErrRightRequired) {
				t.Errorf("%s from uma's key = %v, want ErrRightRequired: a user without users's key carries no permission", name, err)
			}
		}
		if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, u.ID, account.UserChange{Enabled: new(false)}); err != nil {
			t.Fatalf("disable uma = %v", err)
		}
		if keys := keysOf(t, w.f.mem, u.ID); len(keys) != 0 {
			t.Errorf("disabling uma left her keys %v", keyIDs(keys))
		}
		if got := stored(t, w.f, u.ID).MadeBy; !slices.Equal(got, steps(w.root.ID, k.key.LineageIDs...)) {
			t.Errorf("uma came by %v, want root and the creating key's path", got)
		}
	}
}
