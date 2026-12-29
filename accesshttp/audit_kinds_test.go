package accesshttp

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestAuditKinds: docs/configuration.md "HTTP handlers" names an event's
// kind as the route's audit name, then failure or rate_limited for a
// refusal, success for a sign-in or step-up, pending for a step that leaves
// the sign-in pending, credential_set for a temporary password's
// replacement and waiting for an account that waits for approval.
// AuditKinds lists each kind once, every route's failure kind among them;
// a route reading no credential has none.
func TestAuditKinds(t *testing.T) {
	kinds := AuditKinds()
	seen := map[string]bool{}
	for _, k := range kinds {
		if seen[k] {
			t.Errorf("AuditKinds lists %q twice", k)
		}
		seen[k] = true
	}
	for name, kind := range routeFailureKinds {
		if kind != "" && !seen[kind] {
			t.Errorf("%s's refusal kind %q is not listed", name, kind)
		}
	}
	for _, k := range []string{
		"setup.success", "setup.pending", "setup.rate_limited",
		"login.success", "login.pending", "login.credential_set", "login.waiting", "login.rate_limited",
		"stepup.success", "stepup.rate_limited",
		"register.success", "register.pending", "register.waiting",
		"invite.accept.success", "invite.accept.pending",
		"oidc.callback.success", "oidc.create.success", "oidc.admin_link.success",
		"oidc.start.rate_limited", "authKeyCreate.failure", "authTOTPBegin.rate_limited",
	} {
		if !seen[k] {
			t.Errorf("AuditKinds lacks %q", k)
		}
	}
	for _, k := range []string{"authKeyCreate.success", "authState.rate_limited", "setup.credential_set", "register.credential_set", "invite.accept.credential_set", "password.remove.success", "oidc.start.success", "authMe.waiting"} {
		if seen[k] {
			t.Errorf("AuditKinds lists %q, which no route sends", k)
		}
	}
}

// TestEveryPresentedCredentialRefusalAudited: the standard's rules 3.10 and
// 10.5 and ASVS 5.0 V16.3.2. On every route that needs a credential, a
// revoked key, a key without the route's right and an expired session
// each reach Config.Audit as exactly one event of the route's refusal
// kind. A refusal made before the credential is read sends none
// (TestRefusalBeforeCredentialNotAudited).
func TestEveryPresentedCredentialRefusalAudited(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.createUser(t, "root@home", adminRights)
	revoked := e.mintKey(t, "root@home", account.NewKey{Label: "revoked", Rights: []string{access.RightUsers, access.RightAPIKeys}})
	if err := e.svc.RevokeAnyAPIKey(t.Context(), account.OutOfBand("test"), revoked.Key.ID); err != nil {
		t.Fatalf("RevokeAnyAPIKey: %v", err)
	}
	unscoped := e.mintKey(t, "root@home", account.NewKey{Label: "read", Rights: []string{"read"}})
	expired := e.storedSession(t, "root@home", 0, access.DefaultIdleTimeout+time.Minute)
	presented := []struct {
		name string
		send func(*http.Request)
	}{
		{"revoked_key", func(r *http.Request) { withBearer(r, revoked.Plaintext) }},
		{"key_without_right", func(r *http.Request) { withBearer(r, unscoped.Plaintext) }},
		{"expired_session", func(r *http.Request) { r.AddCookie(expired) }},
	}
	for _, rt := range e.h.Routes() {
		if rt.Class == ClassPublic {
			continue
		}
		for _, cred := range presented {
			if rt.Class == ClassKey && cred.name == "key_without_right" {
				continue // any key passes there
			}
			t.Run(rt.Name+"/"+cred.name, func(t *testing.T) {
				r := requestFor(rt, censusPathValue(t, rt), censusBody(t, rt))
				cred.send(r)
				before := len(e.audits.all())
				w := do(rt, r)
				if w.Code < http.StatusBadRequest {
					t.Fatalf("status %d, want a refusal", w.Code)
				}
				events := e.audits.all()[before:]
				want := routeFailureKinds[rt.Name]
				if len(events) != 1 || events[0].Kind != want || !slices.Contains(AuditKinds(), events[0].Kind) {
					t.Errorf("status %d, events %+v, want one %s", w.Code, events, want)
				}
			})
		}
	}
}
