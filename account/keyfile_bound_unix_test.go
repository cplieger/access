//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sealed/v2"
)

// unbounded fails the test unless step answered no error, naming
// sealed.ErrLongTTL apart: the key file's own Sealer refused an expiring
// value.
func unbounded(t testing.TB, step string, err error) {
	t.Helper()
	if errors.Is(err, sealed.ErrLongTTL) {
		t.Fatalf("%s = %v: an expiring value was sealed on the key file's own Sealer", step, err)
	}
	if err != nil {
		t.Fatalf("%s = %v", step, err)
	}
}

// go/sealed's README and docs/rotation.md, "The longest ttl": a key file
// opened with no WithLongestTTL bound refuses every Seal with ErrLongTTL, and
// only a Sealer from Derive takes none. So every expiring value access seals
// goes on a derived Sealer, and what it keeps on the key file's own Sealer is
// at rest. Every expiring value access adds later gets its case here.
func TestNoExpiringValueOnTheKeyFile(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	f := newOIDCFixture(t, rig, pwOptions{edit: func(c *account.Config) {
		c.Sealer, c.TOTP = keys.Sealer(), account.TOTPConfig{Issuer: testIssuer}
	}})
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	bob := passwordUser(t, f.mem, nil, "bob", "")

	in, err := f.login(t.Context(), localClient, "alice", goodPassword)
	unbounded(t, "a password sign-in", err)
	device := deviceOf(t, f.svc, "alice", in.DeviceCookie)
	c := localClient
	c.Device = in.DeviceCookie
	again, err := f.login(t.Context(), c, "alice", goodPassword)
	unbounded(t, "a sign-in presenting the device cookie", err)
	if got := deviceOf(t, f.svc, "alice", again.DeviceCookie); got != device {
		t.Errorf("the sign-in presenting the device cookie answered device %x, want %x", got, device)
	}

	pr := f.sessionPrincipal(t, alice, time.Now())
	e, err := f.svc.BeginTOTP(t.Context(), pr)
	unbounded(t, "BeginTOTP", err)
	_, err = f.svc.FinishTOTP(t.Context(), clientAt(1), pr, account.TOTPFinish{Ticket: e.Ticket, Code: codeNow(secretOf(t, e))})
	unbounded(t, "FinishTOTP", err)

	out, cookie, err := finishPending(t, f.svc, localClient, f.signInFlow(t))
	unbounded(t, "an unlinked identity's callback", err)
	if out.Kind != account.OutcomeNotLinked || cookie == nil {
		t.Fatalf("the unlinked callback = %+v, pending cookie %v; want NotLinked with the cookie", out, cookie)
	}
	_, err = f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie))
	unbounded(t, "PendingOIDC", err)
	linkIdentity(t, f.mem, bob, rig.identity())
	out, err = f.complete(t, localClient, f.signInFlow(t))
	unbounded(t, "a linked identity's callback", err)
	if out.Kind != account.OutcomeSignedIn || out.SignedIn.User == nil || out.SignedIn.User.ID != bob.ID {
		t.Fatalf("the linked callback = %+v, want bob signed in", out)
	}

	root := mustUser(t, f.mem, "root", access.RoleAdmin)
	rootP := f.sessionPrincipal(t, root, time.Now())
	first, err := f.svc.Users(t.Context(), rootP, account.UserFilter{}, account.PageRequest{Limit: 1})
	unbounded(t, "the first page of Users", err)
	second, err := f.svc.Users(t.Context(), rootP, account.UserFilter{}, account.PageRequest{Cursor: first.NextCursor, Limit: 1})
	unbounded(t, "the second page of Users", err)
	if second.Offset != 1 || second.PrevCursor == "" {
		t.Errorf("the second page = offset %d, prev cursor %t; want offset 1 and a prev cursor", second.Offset, second.PrevCursor != "")
	}

	records, err := f.mem.ListTOTP(t.Context(), 0, 100)
	if err != nil || len(records) != 1 {
		t.Fatalf("ListTOTP = %d records, %v; want alice's", len(records), err)
	}
	for _, rec := range records {
		if _, _, err := keys.Sealer().OpenAtRest(totpPurpose(rec.UserID), rec.Sealed); err != nil {
			t.Errorf("user %d's TOTP record does not open at rest on the key file's Sealer: %v", rec.UserID, err)
		}
	}
	storedFailureKey(t, f.mem, keys.Sealer())
}
