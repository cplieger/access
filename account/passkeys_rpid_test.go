package account_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/webauthn"
)

// rpReads records the relying-party ID of every PasskeysByUserID read
// inside the store's Updates and Views.
type rpReads struct {
	account.Store
	mu   *sync.Mutex
	seen *[]string
}

func (r rpReads) Update(ctx context.Context, fn func(tx account.Tx) error) error {
	return r.Store.Update(ctx, func(tx account.Tx) error { return fn(rpReadsTx{Tx: tx, r: r}) })
}

func (r rpReads) View(ctx context.Context, fn func(tx account.Tx) error) error {
	return r.Store.View(ctx, func(tx account.Tx) error { return fn(rpReadsTx{Tx: tx, r: r}) })
}

func (r rpReads) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := *r.seen
	*r.seen = nil
	return out
}

type rpReadsTx struct {
	account.Tx
	r rpReads
}

func (t rpReadsTx) PasskeysByUserID(ctx context.Context, userID int64, rpID string) ([]access.PasskeyCredential, error) {
	t.r.mu.Lock()
	*t.r.seen = append(*t.r.seen, rpID)
	t.r.mu.Unlock()
	return t.Tx.PasskeysByUserID(ctx, userID, rpID)
}

// credentialIDs is the credential IDs of a creation's excludeCredentials
// and a request's allowCredentials (WebAuthn L3 §5.4 and §5.5).
func credentialIDs(t *testing.T, options json.RawMessage) [][]byte {
	t.Helper()
	var o struct {
		Exclude []struct{ ID string } `json:"excludeCredentials"`
		Allow   []struct{ ID string } `json:"allowCredentials"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		t.Fatalf("options %s: %v", options, err)
	}
	var out [][]byte
	for _, d := range append(o.Exclude, o.Allow...) {
		id, err := base64.RawURLEncoding.DecodeString(d.ID)
		if err != nil {
			t.Fatalf("credential ID %q: %v", d.ID, err)
		}
		out = append(out, id)
	}
	return out
}

// TestPasskeyOfAnotherRPNeverLoaded_WebAuthn4: a credential is used only
// with the RP ID it was registered with (WebAuthn L3 §4, RP ID). Once the
// relying party's ID changes, a passkey registered under the old one is
// never read: no ceremony offers, excludes or accepts it, no list or count
// shows it, and no rename or removal reaches it. With passkeys off no
// passkey is read at all. Deleting the user still deletes it.
func TestPasskeyOfAnotherRPNeverLoaded_WebAuthn4(t *testing.T) {
	t.Parallel()
	build := func(id string) (*webauthn.RelyingParty, access.Origin) {
		rp, err := webauthn.New(webauthn.RPConfig{ID: id, DisplayName: "Example", Origins: []string{"https://" + id}})
		if err != nil {
			t.Fatalf("webauthn.New(%s): %v", id, err)
		}
		origin, err := access.ParseOrigin("https://" + id)
		if err != nil {
			t.Fatalf("ParseOrigin: %v", err)
		}
		return rp, origin
	}
	oldRP, oldOrigin := build(foreignRP)
	newRP, origin := build(rpID)
	var (
		current atomic.Pointer[webauthn.RelyingParty]
		mu      sync.Mutex
		seen    []string
	)
	reads := rpReads{mu: &mu, seen: &seen}
	current.Store(oldRP)
	p := newPW(t, pwOptions{edit: func(c *account.Config) {
		c.Passkeys = webauthn.Method(current.Load)
		reads.Store = c.Store
		c.Store = reads
	}})
	ctx := t.Context()
	alice := passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
	admin := mustUser(t, p.mem, "root", access.RoleAdmin)
	adminPr, _ := p.signedInVia(t, admin, access.MethodPassword)
	register := func(origin access.Origin, dev *accesstest.PasskeyDevice) (account.Passkey, json.RawMessage) {
		t.Helper()
		pr, _ := p.signedInVia(t, alice, access.MethodPassword)
		begun, err := p.svc.PasskeyRegisterBegin(ctx, localClient, pr, origin, account.SecondFactorProof{})
		if err != nil {
			t.Fatalf("PasskeyRegisterBegin: %v", err)
		}
		reg, err := p.svc.PasskeyRegisterFinish(ctx, pr, begun.ID, bytes.NewReader(dev.Register(begun.Options)))
		if err != nil {
			t.Fatalf("PasskeyRegisterFinish: %v", err)
		}
		return reg.Passkey, begun.Options
	}
	oldDev, newDev := accesstest.NewPasskeyDevice(t), accesstest.NewPasskeyDevice(t)
	stale, _ := register(oldOrigin, oldDev)
	current.Store(newRP)
	reads.take()
	live, creation := register(origin, newDev)
	pr, _ := p.signedInVia(t, alice, access.MethodPassword)

	if got := credentialIDs(t, creation); len(got) != 0 {
		t.Errorf("the registration's excludeCredentials = %x, want none: alice held no passkey under %s", got, rpID)
	}
	t.Run("ceremonies", func(t *testing.T) {
		begun, err := p.svc.StepUpPasskeyBegin(ctx, pr, origin)
		if err != nil {
			t.Fatalf("StepUpPasskeyBegin: %v", err)
		}
		if got := credentialIDs(t, begun.Options); len(got) != 1 || !bytes.Equal(got[0], live.Credential.CredentialID) {
			t.Errorf("the step-up's allowCredentials = %x, want only %x", got, live.Credential.CredentialID)
		}
		for name, dev := range map[string]*accesstest.PasskeyDevice{"old": oldDev, "new": newDev} {
			login, err := p.svc.PasskeyLoginBegin(ctx, localClient, origin)
			if err != nil {
				t.Fatalf("PasskeyLoginBegin: %v", err)
			}
			_, err = p.svc.PasskeyLoginFinish(ctx, localClient, login.ID, bytes.NewReader(dev.Assert(login.Options)))
			if (err == nil) != (name == "new") {
				t.Errorf("a sign-in with the %s relying party's passkey = %v", name, err)
			}
		}
	})
	t.Run("list_and_counts", func(t *testing.T) {
		listed, err := p.svc.Passkeys(ctx, pr)
		if err != nil || len(listed) != 1 || listed[0].Credential.ID != live.Credential.ID {
			t.Errorf("Passkeys = %+v, %v; want only %d", listed, err, live.Credential.ID)
		}
		if me, err := p.svc.Me(ctx, pr); err != nil || me.Methods.PasskeyCount != 1 {
			t.Errorf("Me.Methods.PasskeyCount = %d, %v; want 1", me.Methods.PasskeyCount, err)
		}
		users, err := p.svc.Users(ctx, adminPr, account.UserFilter{})
		if err != nil {
			t.Fatalf("Users: %v", err)
		}
		for i := range users {
			if users[i].User.ID == alice.ID && users[i].PasskeyCount != 1 {
				t.Errorf("listed PasskeyCount = %d, want 1", users[i].PasskeyCount)
			}
		}
	})
	t.Run("management", func(t *testing.T) {
		if err := p.svc.RenamePasskey(ctx, pr, stale.Credential.ID, "old"); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("RenamePasskey(the old relying party's) = %v, want ErrNotFound", err)
		}
		if err := p.svc.RemovePasskey(ctx, localClient, pr, stale.Credential.ID, account.SecondFactorProof{}); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("RemovePasskey(the old relying party's) = %v, want ErrNotFound", err)
		}
		if got := passkeysOf(t, p.mem, alice.ID); len(got) != 2 || !slices.ContainsFunc(got, func(pk access.PasskeyCredential) bool {
			return pk.ID == stale.Credential.ID && pk.Name == stale.Credential.Name
		}) {
			t.Errorf("stored passkeys = %+v, want both, the old one unchanged", got)
		}
	})
	if got := reads.take(); slices.ContainsFunc(got, func(id string) bool { return id != rpID }) {
		t.Errorf("PasskeysByUserID read under %q, want only %q", got, rpID)
	}

	current.Store(nil)
	t.Run("passkeys_off", func(t *testing.T) {
		if listed, err := p.svc.Passkeys(ctx, pr); err != nil || len(listed) != 0 {
			t.Errorf("Passkeys while off = %d, %v; want none", len(listed), err)
		}
		if me, err := p.svc.Me(ctx, pr); err != nil || me.Methods.PasskeyCount != 0 {
			t.Errorf("Me.Methods.PasskeyCount while off = %d, %v; want 0", me.Methods.PasskeyCount, err)
		}
		if err := p.svc.RenamePasskey(ctx, pr, live.Credential.ID, "laptop"); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("RenamePasskey while off = %v, want ErrNotFound", err)
		}
		if err := p.svc.DeleteUser(ctx, adminPr, alice.ID); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		if got := reads.take(); len(got) != 0 {
			t.Errorf("PasskeysByUserID read under %q while off, want no read", got)
		}
		if got := passkeysOf(t, p.mem, alice.ID); len(got) != 0 {
			t.Errorf("alice's passkeys after DeleteUser = %+v, want none of either relying party", got)
		}
	})
}
