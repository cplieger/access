package accesshttp

import (
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// retiringRequest is what one route sends for the walk: the user whose ID
// fills {id}, "" for none, and its body.
type retiringRequest struct {
	target string
	right  string // the right that a superseded secret has no more, "" for none
	body   func(t testing.TB) string
	invite bool // {id} is an invite the key gave
}

func literal(body string) func(testing.TB) string { return func(testing.TB) string { return body } }

// Every route a key can reach, sorted by the rule that a retiring secret
// cannot create or restore a way in. A route in
// keyIssuing issues a credential or changes a binding, so a key's
// superseded secret is refused there; keyGrantsNothing names why a route's
// writes stay open; keyReads write nothing.
var (
	keyIssuing = map[string]retiringRequest{
		"authKeyCreate": {body: func(t testing.TB) string { return keyBody(t, "child", access.RightAPIKeys) }},
		"authAdminUserCreate": {body: func(t testing.TB) string {
			return jsonBody(t, NewUserRequest{Username: "carol@home", Rights: plainRights})
		}},
		"authAdminInvite":     {body: literal(`{"username":"invitee@home","rights":["read"]}`)},
		"authAdminInviteSend": {invite: true, body: literal("")},
		// Its disable and rights-only bodies stay open: account's TestGuardRetiringKeyDisableAllowed.
		"authAdminUserUpdate": {target: "dave@home", body: literal(`{"enabled":true}`)},
		"authAdminOIDCUnlink": {target: "alice@home", body: literal("")},
		"authAdminSSOApply":   {right: access.RightSignIn, body: literal(`{"mode":"alongside"}`)},
	}
	keyGrantsNothing = map[string]string{
		"authAdminUsersDelete":  "deleting an account leaves no way in",
		"authAdminKeyRevoke":    "revoking any key is no new power and issues nothing",
		"authAdminInviteRevoke": "withdrawing an invite removes a way in",
		"authKeyRevoke":         "revoking the caller's own key removes access",
		"authKeyRename":         "a label is no authentication state",
	}
	keyReads = []string{"authKeys", "authKeySelf", "authAdminUsers", "authAdminUserFactors", "authAdminUserBrowsers", "authAdminSSOReadiness", "authAdminKeys", "authAdminTokens", "authAdminSecurityLog"}
)

// TestKeyRoutesClassified fails on a route a key can reach that the walk
// does not sort, so a new key route cannot skip the retiring-secret rule.
func TestKeyRoutesClassified(t *testing.T) {
	t.Parallel()
	reachable := map[string]bool{}
	for i := range specs {
		s := &specs[i]
		if s.right == "" && s.class != ClassKey {
			continue
		}
		reachable[s.name] = true
		_, issues := keyIssuing[s.name]
		_, open := keyGrantsNothing[s.name]
		read := slices.Contains(keyReads, s.name)
		switch {
		case !issues && !open && !read:
			t.Errorf("%s (%s) admits a key and is in no list of the retiring-secret walk", s.name, s.op)
		case issues && open:
			t.Errorf("%s is listed as issuing and as open", s.name)
		case read && (issues || open):
			t.Errorf("%s is listed as a read and as a write", s.name)
		case read != (s.method == http.MethodGet):
			t.Errorf("%s is %s, read %t: a key's reads are its GET routes", s.name, s.method, read)
		}
	}
	listed := slices.Concat(slices.Collect(maps.Keys(keyIssuing)), slices.Collect(maps.Keys(keyGrantsNothing)), keyReads)
	for _, name := range listed {
		if !reachable[name] {
			t.Errorf("the walk lists %s, which no key can reach", name)
		}
	}
}

// TestRetiringKeyIssuesNothing checks the retiring-secret rule through the
// wire: a key presenting the secret a rotation superseded gets 403
// auth_forbidden, reason key_retiring, from every route in keyIssuing, and
// auth_right_required where it has lost the route's right with the rotation.
func TestRetiringKeyIssuesNothing(t *testing.T) {
	t.Parallel()
	for name, req := range keyIssuing {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := mailing(make(mailbox, 1))
			mail := opts.edit
			opts.edit = func(cfg *account.Config) {
				if mail != nil {
					mail(cfg)
				}
				cfg.Rights = append(slices.Clone(cfg.Rights), account.Right{Name: access.RightSignIn})
			}
			e := newEnv(t, opts)
			e.rootSession(t)
			e.createUser(t, "dave@home", userRights)
			dave := e.user(t, "dave@home")
			dave.Enabled = false
			if err := e.mem.UpdateUser(t.Context(), dave); err != nil {
				t.Fatalf("disable dave: %v", err)
			}
			if err := e.mem.SetTOTP(t.Context(), access.TOTP{UserID: e.user(t, "alice@home").ID, Sealed: "sealed", CreatedAt: time.Now()}); err != nil {
				t.Fatalf("SetTOTP: %v", err)
			}
			key := e.mintKey(t, "root@home", account.NewKey{Label: "ops", Rights: []string{access.RightUsers, access.RightAPIKeys, access.RightSignIn}})
			if _, err := e.svc.RotateAPIKey(t.Context(), account.OutOfBand("test"), key.Key.ID); err != nil {
				t.Fatalf("RotateAPIKey: %v", err)
			}
			id := ""
			if req.target != "" {
				id = e.userID(t, req.target)
			}
			if req.invite {
				_, tok := access.NewOneTimeToken(access.PurposeInvite, time.Hour, time.Now())
				tok.Rights, tok.Username, tok.IssuedByKey, tok.IssuedByUser = []string{"read"}, "invitee@home", key.Key.ID, e.user(t, "root@home").ID
				if err := e.mem.CreateOneTimeToken(t.Context(), tok); err != nil {
					t.Fatalf("CreateOneTimeToken: %v", err)
				}
				id = tok.ID
			}
			w := do(e.route(t, name), withBearer(e.at(t, name, id, req.body(t)), key.Plaintext))
			if req.right != "" {
				if got := e.requireRefused(t, w, access.CodeRightRequired); got.Right != req.right {
					t.Errorf("right %q, want %s", got.Right, req.right)
				}
				return
			}
			if got := e.requireRefused(t, w, access.CodeForbidden); got.Reason != account.ReasonKeyRetiring {
				t.Errorf("reason %q, want %s", got.Reason, account.ReasonKeyRetiring)
			}
		})
	}
}
