package accesshttp

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

func onePerson(c *account.Config) { c.Policy = account.SingleOwnerPolicy{} }

// TestAnAppOfOnePersonHasNoRoutesAboutOthers: docs/configuration.md, "One person or
// several". Every other route is there in both.
func TestAnAppOfOnePersonHasNoRoutesAboutOthers(t *testing.T) {
	b, err := os.ReadFile("testdata/route-expectations.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []routeExpectation
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, r := range rows {
		if r.Others {
			left = append(left, r.Name)
		}
	}
	slices.Sort(left)
	names := func(e *env) (out []string) {
		for _, rt := range e.h.Routes() {
			out = append(out, rt.Name)
		}
		return out
	}
	one, several := names(newEnv(t, envOptions{edit: onePerson})), names(newEnv(t, envOptions{}))
	var gone []string
	for _, n := range several {
		if !slices.Contains(one, n) {
			gone = append(gone, n)
		}
	}
	slices.Sort(gone)
	if !slices.Equal(gone, left) || len(one)+len(gone) != len(several) {
		t.Errorf("an app of one person lacks %q, want %q", gone, left)
	}
	var described []string
	for _, d := range Descriptors(DescriptorConfig{Prefix: "/p", OIDCPrefix: "/o", OnePerson: true}) {
		described = append(described, d.Name)
	}
	if !slices.Equal(described, one) {
		t.Errorf("Descriptors names %q, want the routes %q", described, one)
	}
}

// TestWhoReadsTheLogOfOnePerson: nobody has the right for people there, so the one
// for API keys reads the log, and its sentence says so. Among several people it
// does not.
func TestWhoReadsTheLogOfOnePerson(t *testing.T) {
	for name, tc := range map[string]struct {
		edit  func(*account.Config)
		right string
		want  int
	}{
		"one_person":           {edit: onePerson, right: access.RightAPIKeys, want: http.StatusOK},
		"one_person_no_right":  {edit: onePerson, right: "read", want: http.StatusForbidden},
		"several_people":       {right: access.RightAPIKeys, want: http.StatusForbidden},
		"several_people_users": {right: access.RightUsers, want: http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOptions{edit: tc.edit})
			e.createUser(t, "root@home", adminRights)
			key, err := e.svc.CreateAPIKey(t.Context(), account.OutOfBand("test"), e.user(t, "root@home").ID, account.NewKey{Label: "reader", Rights: []string{tc.right}})
			if err != nil {
				t.Fatalf("CreateAPIKey: %v", err)
			}
			rt := e.route(t, "authAdminSecurityLog")
			r := request(rt, "")
			r.Header.Set("Authorization", "Bearer "+key.Plaintext.Reveal())
			if w := do(rt, r); w.Code != tc.want {
				t.Errorf("the log for a key with %q = %d, want %d", tc.right, w.Code, tc.want)
			}
		})
	}
	const says = "Create API keys with at most the same permissions, and read the security log."
	for _, r := range newEnv(t, envOptions{edit: onePerson}).svc.Rights() {
		if r.Name == access.RightAPIKeys && r.Allows != says {
			t.Errorf("the tick says %q, want %q", r.Allows, says)
		}
	}
	own := func(c *account.Config) {
		onePerson(c)
		c.Rights = []account.Right{{Name: access.RightAPIKeys, Allows: "Make keys for scripts."}}
	}
	if got := newEnv(t, envOptions{edit: own}).svc.Rights()[0].Allows; got != "Make keys for scripts. Read the security log." {
		t.Errorf("beside an app's own sentence the tick says %q, want the log named too", got)
	}
}

// TestTheOneOwnerGetsBackThroughANewIdentity: docs/identity.md, "Recovering an
// account". Their identity at the provider is another one now. The command on the
// server takes the old link away and gives a temporary password; with it they sign in
// as always, and link the new identity from their own account.
func TestTheOneOwnerGetsBackThroughANewIdentity(t *testing.T) {
	e := newEnv(t, envOptions{edit: onePerson})
	idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
	e.createUser(t, "root@home", adminRights)
	e.linkUser(t, "root@home", access.OIDCIdentity{Issuer: idp.Issuer(), Subject: "the-old-one"})
	issued, err := e.svc.AdminRelinkOIDC(t.Context(), account.OutOfBand("cli"), e.user(t, "root@home").ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("AdminRelinkOIDC: %v", err)
	}
	b := newBrowser(t)
	login, choose := e.route(t, "authLoginPassword"), e.route(t, "authLoginSetPassword")
	in := decoded[SignInOutcome](t, e, b.send(login, b.request(login, jsonBody(t, LoginRequest{Username: "root@home", Password: issued.Password.Reveal()}))), http.StatusOK)
	if in.Pending == nil {
		t.Fatalf("the temporary password answers %+v, want the step for a new password", in)
	}
	const chosen = "an-own-long-password-again"
	decoded[SignInOutcome](t, e, b.send(choose, b.request(choose, jsonBody(t, SetPasswordRequest{Ticket: in.Pending.Ticket, Password: chosen}))), http.StatusOK)
	if out := decoded[SignInOutcome](t, e, b.send(login, b.request(login, jsonBody(t, LoginRequest{Username: "root@home", Password: chosen}))), http.StatusOK); out.SignedIn == nil {
		t.Fatalf("the new password answers %+v, want a session", out)
	}
	e.sessionFlow(t, b, idp, "authOIDCStartLink", "/account", nil)
	e.linkHeld(t, b)
	if root := e.user(t, "root@home"); root.OIDC.Subject != accesstest.DefaultIdPSubject {
		t.Errorf("the stored link is %+v, want the new identity", root.OIDC)
	}
}
