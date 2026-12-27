package accesshttp

import (
	"encoding/base32"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/masked"
)

// A TOTP record sealed by access's own sealer before go/sealed opens under no
// key of Config.Sealer, so the code step answers 503
// auth_second_factor_unavailable (docs/totp.md, "Signing in with a second
// factor"), with no Retry-After, since waiting brings no key back.
func TestAccessSealerTOTPRecordAnswersUnavailable(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../account/testdata/upgrade/access-sealer-totp.json")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var fx struct {
		TOTPCreatedAt time.Time `json:"totp_created_at"`
		Username      string    `json:"username"`
		Password      string    `json:"password"`
		PasswordHash  string    `json:"password_hash"`
		TOTPSecret    string    `json:"totp_secret"`
		TOTPSealed    string    `json:"totp_sealed"`
		UserID        int64     `json:"user_id"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(fx.TOTPSecret)
	if err != nil {
		t.Fatalf("the fixture's TOTP secret: %v", err)
	}
	e := newEnv(t, totpOn)
	u := &access.User{Username: fx.Username, PasswordHash: access.NewHash(fx.PasswordHash), Role: access.RoleUser, Enabled: true, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: fx.TOTPCreatedAt}
	if err := e.mem.CreateUser(t.Context(), u); err != nil || u.ID != fx.UserID {
		t.Fatalf("CreateUser = ID %d, %v; want the fixture's %d", u.ID, err, fx.UserID)
	}
	if err := e.mem.SetTOTP(t.Context(), access.TOTP{UserID: u.ID, Sealed: fx.TOTPSealed, CreatedAt: fx.TOTPCreatedAt}); err != nil {
		t.Fatalf("SetTOTP: %v", err)
	}
	out, err := e.svc.PasswordLogin(t.Context(), account.Client{Secure: true}, account.Credentials{Username: fx.Username, Password: masked.NewSecret(fx.Password)})
	if err != nil || out.Pending == nil {
		t.Fatalf("PasswordLogin = %v, want a pending sign-in", err)
	}
	w := do(e.route(t, "authLoginCode"), e.post(t, "authLoginCode", jsonBody(t, CodeRequest{Ticket: out.Pending.Ticket.Reveal(), Code: codeNow(secret)})))
	errs := e.errs.all()
	if w.Code != http.StatusServiceUnavailable || len(errs) != 1 || errs[0].Code != access.CodeSecondFactorUnavailable {
		t.Fatalf("the old app's correct code = %d, %+v; want 503 auth_second_factor_unavailable", w.Code, errs)
	}
	if errs[0].RetryAfter != 0 {
		t.Errorf("RetryAfter = %v, want none", errs[0].RetryAfter)
	}
}
