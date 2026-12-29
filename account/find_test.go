package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// FindUser is for the server's commands alone, and reads a name as a sign-in
// does.
func TestFindUser(t *testing.T) {
	t.Parallel()
	f := newPW(t, pwOptions{})
	if _, err := f.svc.FindUser(t.Context(), socket, ""); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("the owner of an empty app = %v, want ErrNotFound", err)
	}
	root := mustOwner(t, f.mem, "root@home")
	alice := mustUser(t, f.mem, "alice@home", userRights)
	for name, want := range map[string]*access.User{"": root, "ALICE@home": alice, "alice@home": alice} {
		if u, err := f.svc.FindUser(t.Context(), socket, name); err != nil || u.ID != want.ID {
			t.Errorf("FindUser(%q) = %+v, %v; want %s", name, u, err, want.Username)
		}
	}
	if _, err := f.svc.FindUser(t.Context(), socket, "eve@home"); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("FindUser of nobody = %v, want ErrNotFound", err)
	}
	if _, err := f.svc.FindUser(t.Context(), account.As(f.sessionPrincipal(t, root, time.Now())), "alice@home"); reason(err) != account.ReasonOutOfBandOnly {
		t.Errorf("FindUser by a session = %v, want out_of_band_only", err)
	}
	off := mustOwner(t, f.mem, "off@home")
	off.Enabled = false
	if err := f.mem.UpdateUser(t.Context(), off); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	if u, err := f.svc.FindUser(t.Context(), socket, ""); err != nil || u.ID != root.ID {
		t.Errorf("the owner beside a disabled one = %+v, %v; want root", u, err)
	}
	mustOwner(t, f.mem, "otto@home")
	if _, err := f.svc.FindUser(t.Context(), socket, ""); !errors.Is(err, account.ErrNotSingleUser) {
		t.Errorf("the owner of two = %v, want ErrNotSingleUser", err)
	}
}
