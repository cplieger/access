package conformance

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// TestFirstSetupOnce runs two first setups at once, each under its own
// username, through the Go call and the mounted handler under both
// policies: exactly one account exists afterwards and it is the owner,
// the other setup answering auth_setup_complete (the standard's rule 2.1;
// Pocket ID's GHSA-x6w5-6mr5-mxrx is the race this pins).
func TestFirstSetupOnce(t *testing.T) {
	t.Parallel()
	for _, pol := range policies {
		for _, via := range []string{"go", "http"} {
			t.Run(pol.name+"/"+via, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t, pol, options{})
				names := []string{"first@home", "second@home"}
				refused := make([]bool, len(names))
				start := make(chan struct{})
				var wg sync.WaitGroup
				for i, name := range names {
					var r *http.Request
					if via == "http" {
						r = w.request(t, "authSetupPassword", "", jsonOf(t, accesshttp.SetupPasswordRequest{Username: name, Password: password}))
					}
					wg.Go(func() {
						<-start
						if via == "go" {
							_, err := w.svc.SetupWithPassword(context.WithoutCancel(t.Context()), client(), account.SetupPassword{Username: name, Password: masked.NewSecret(password)})
							refused[i] = errors.Is(err, account.ErrSetupComplete)
							return
						}
						resp, err := w.client.Do(r)
						if err != nil {
							return
						}
						a := answer{status: resp.StatusCode}
						_ = a.read(resp)
						_ = resp.Body.Close()
						refused[i] = a.code() == access.CodeSetupComplete
					})
				}
				close(start)
				wg.Wait()
				users, err := w.mem.ListUsers(t.Context())
				if err != nil {
					t.Fatalf("ListUsers: %v", err)
				}
				if len(users) != 1 || !users[0].Owner {
					t.Fatalf("%d accounts after two setups, want exactly one owner", len(users))
				}
				for i, name := range names {
					if (name == users[0].Username) == refused[i] {
						t.Errorf("setup of %s refused %t, the stored account is %s", name, refused[i], users[0].Username)
					}
				}
			})
		}
	}
}
