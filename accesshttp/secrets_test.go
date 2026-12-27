package accesshttp_test

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

const secretsPassword = "correct-horse-battery-staple-9" // gitleaks:allow (test fixture password)

// adminCodeText is the first code of web/testdata/admin-code/vectors.json.
const adminCodeText = "000G-40R4-0M30-E209-185G-R3EG"

// recordingAccount records, per operation, the Reveal of every Secret a
// handler passes, and answers success; the guard still runs on the real
// Service it embeds.
type recordingAccount struct {
	accesshttp.AccountAPI
	got map[string][]string
	mu  sync.Mutex
}

func (a *recordingAccount) record(op string, secrets ...access.Secret) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range secrets {
		a.got[op] = append(a.got[op], s.Reveal())
	}
}

var signedIn = account.SignedIn{User: &access.User{ID: 1, Username: "x"}}

func (a *recordingAccount) SetupWithPassword(_ context.Context, _ account.Client, in account.SetupPassword) (account.LoginResult, error) {
	a.record("authSetupPassword", in.Token, in.Password)
	return account.LoginResult{SignedIn: signedIn}, nil
}

func (a *recordingAccount) PasswordLogin(_ context.Context, _ account.Client, in account.Credentials) (account.LoginResult, error) {
	a.record("authLoginPassword", in.Password)
	return account.LoginResult{SignedIn: signedIn}, nil
}

func (a *recordingAccount) SetCredentialPassword(_ context.Context, _ account.Client, ticket, password access.Secret) (account.LoginResult, error) {
	a.record("authLoginSetPassword", ticket, password)
	return account.LoginResult{SignedIn: signedIn}, nil
}

func (a *recordingAccount) AcceptInvitePassword(_ context.Context, _ account.Client, in account.AcceptInvite) (account.LoginResult, error) {
	a.record("authInviteAcceptPassword", in.Token, in.Password)
	return account.LoginResult{SignedIn: signedIn}, nil
}

func (a *recordingAccount) RegisterPassword(_ context.Context, _ account.Client, in account.Registration) (account.RegistrationResult, error) {
	a.record("authRegisterPassword", in.Password)
	return account.RegistrationResult{SignedIn: signedIn}, nil
}

func (a *recordingAccount) AcceptInviteOIDCBegin(_ context.Context, _ account.Client, _ http.ResponseWriter, _ *http.Request, token access.Secret) (string, error) {
	a.record("authInviteAcceptOIDC", token)
	return "https://idp.example.com/authorize", nil
}

func (a *recordingAccount) StepUpPassword(_ context.Context, _ account.Client, _ access.Principal, password access.Secret) (account.Issued, error) {
	a.record("authStepUpPassword", password)
	return account.Issued{}, nil
}

func (a *recordingAccount) SetPassword(_ context.Context, _ account.Client, _ access.Principal, current, password access.Secret) (account.PasswordSet, error) {
	a.record("authPasswordSet", current, password)
	return account.PasswordSet{}, nil
}

func (a *recordingAccount) RemovePassword(_ context.Context, _ account.Client, _ access.Principal, current access.Secret) (account.Issued, error) {
	a.record("authPasswordRemove", current)
	return account.Issued{}, nil
}

func (a *recordingAccount) SignInWithCode(_ context.Context, _ account.Client, ticket, code access.Secret) (account.LoginResult, error) {
	a.record("authLoginCode", ticket, code)
	return account.LoginResult{SignedIn: signedIn}, nil
}

func (a *recordingAccount) SignInWithRecoveryCode(_ context.Context, _ account.Client, ticket, code access.Secret) (account.LoginResult, error) {
	a.record("authLoginRecoveryCode", ticket, code)
	return account.LoginResult{SignedIn: signedIn}, nil
}

func (a *recordingAccount) PendingTOTPFinish(_ context.Context, _ account.Client, ticket, code access.Secret) (account.EnrolmentResult, error) {
	a.record("authPendingTOTPFinish", ticket, code)
	return account.EnrolmentResult{SignedIn: signedIn}, nil
}

func (a *recordingAccount) RedeemAdminCode(_ context.Context, _ account.Client, code access.Secret) (account.AdminCodeResult, error) {
	a.record("authLoginAdminCode", code)
	return account.AdminCodeResult{Link: true}, nil
}

func (a *recordingAccount) OIDCStartRecover(_ account.Client, _ http.ResponseWriter, _ *http.Request, code access.Secret) (string, error) {
	a.record("authOIDCStartRecover", code)
	return "https://idp.example.com/authorize", nil
}

func (a *recordingAccount) StepUpCode(_ context.Context, _ account.Client, _ access.Principal, code access.Secret) (account.Issued, error) {
	a.record("authStepUpCode", code)
	return account.Issued{}, nil
}

func (a *recordingAccount) FinishTOTP(_ context.Context, _ account.Client, _ access.Principal, in account.TOTPFinish) (account.Enrolled, error) {
	a.record("authTOTPFinish", in.Ticket, in.Code, in.CurrentCode)
	return account.Enrolled{}, nil
}

func newService(t *testing.T) (*account.Service, *access.Authenticator, *accesstest.MemStore) {
	t.Helper()
	mem := accesstest.NewMemStore()
	authn, err := access.New(mem, access.Config{})
	if err != nil {
		t.Fatal(err)
	}
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		t.Fatal(err)
	}
	lcfg := ratelimit.DefaultConfig()
	lcfg.Devices = access.NewEphemeralSealer()
	limiter, err := ratelimit.New(t.Context(), lcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limiter.Shutdown(context.Background()) })
	svc, err := account.New(t.Context(), account.Config{
		Store: mem, Policy: account.RolePolicy{}, Authenticator: authn, Hasher: hasher, Limiter: limiter,
		Rules:      func() account.Rules { return account.Rules{} },
		FailureKey: []byte("accesshttp-test-failure-key-32by"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	return svc, authn, mem
}

// secretKeys are the request keys that carry a password, a token or a
// one-time code.
var secretKeys = []string{"password", "token", "current_password", "code", "current_code"}

// secretCase is one secret-bearing request route's valid body, the secrets
// account must receive from it, and the ones whose absence is a refusal.
type secretCase struct {
	cookie   *http.Cookie
	body     map[string]string
	want     []string
	required []string
}

// secretsFixture is a Handler over a recordingAccount, with a case per
// secret-bearing request route; errs is handed every refusal.
func secretsFixture(t *testing.T, errs func(access.Error)) (*accesshttp.Handler, *recordingAccount, map[string]secretCase) {
	t.Helper()
	svc, authn, mem := newService(t)
	alice, err := svc.CreateUser(t.Context(), account.OutOfBand("test"), account.NewUser{Username: "alice", Role: access.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if alice.PasswordHash, err = hasher.Hash(t.Context(), secretsPassword); err != nil {
		t.Fatal(err)
	}
	if err := mem.UpdateUser(t.Context(), alice); err != nil {
		t.Fatal(err)
	}
	cfg := authn.Cookie()
	out, err := svc.PasswordLogin(t.Context(), account.Client{Secure: true, Host: "app.example.com"}, account.Credentials{Username: "alice", Password: access.NewSecret(secretsPassword)})
	if err != nil || out.Pending != nil {
		t.Fatalf("PasswordLogin = %+v, %v, want a session", out.Pending, err)
	}
	in := out.SignedIn
	session := &http.Cookie{Name: cfg.CookieName(), Value: in.Token.Reveal()}

	fake := &recordingAccount{AccountAPI: svc, got: map[string][]string{}}
	h, err := accesshttp.NewWithAccount(accesshttp.Config{
		Errors: func(w http.ResponseWriter, _ *http.Request, e access.Error) {
			errs(e)
			w.WriteHeader(e.Status)
		},
		Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc",
	}, fake)
	if err != nil {
		t.Fatal(err)
	}
	// required is the route's own: a setup token is optional (Rules decides
	// whether setup needs one), an absent current password is account's to
	// refuse.
	cases := map[string]secretCase{
		"authSetupPassword":        {body: map[string]string{"token": "tok-setup", "username": "bob", "password": "pw-setup"}, want: []string{"tok-setup", "pw-setup"}, required: []string{"password"}},
		"authLoginPassword":        {body: map[string]string{"username": "bob", "password": "pw-login"}, want: []string{"pw-login"}, required: []string{"password"}},
		"authLoginSetPassword":     {body: map[string]string{"ticket": "tk-set", "password": "pw-set"}, want: []string{"tk-set", "pw-set"}, required: []string{"ticket", "password"}},
		"authInviteAcceptPassword": {body: map[string]string{"token": "tok-invite", "password": "pw-invite"}, want: []string{"tok-invite", "pw-invite"}, required: []string{"token", "password"}},
		"authInviteAcceptOIDC":     {body: map[string]string{"token": "tok-invite-oidc"}, want: []string{"tok-invite-oidc"}, required: []string{"token"}},
		"authRegisterPassword":     {body: map[string]string{"username": "carol", "password": "pw-register"}, want: []string{"pw-register"}, required: []string{"password"}},
		"authStepUpPassword":       {cookie: session, body: map[string]string{"password": "pw-stepup"}, want: []string{"pw-stepup"}, required: []string{"password"}},
		"authPasswordSet":          {cookie: session, body: map[string]string{"current_password": "pw-current", "password": "pw-next"}, want: []string{"pw-current", "pw-next"}, required: []string{"password"}},
		"authPasswordRemove":       {cookie: session, body: map[string]string{"current_password": "pw-removed"}, want: []string{"pw-removed"}},
		"authLoginCode":            {body: map[string]string{"ticket": "tk-code", "code": "123 456"}, want: []string{"tk-code", "123 456"}, required: []string{"ticket"}},
		"authLoginRecoveryCode":    {body: map[string]string{"ticket": "tk-recovery", "code": "rc-recovery"}, want: []string{"tk-recovery", "rc-recovery"}, required: []string{"ticket"}},
		"authPendingTOTPFinish":    {body: map[string]string{"ticket": "tk-pending", "code": "234567"}, want: []string{"tk-pending", "234567"}, required: []string{"ticket"}},
		"authLoginAdminCode":       {body: map[string]string{"code": adminCodeText}, want: []string{adminCodeText}, required: []string{"code"}},
		"authOIDCStartRecover":     {body: map[string]string{"code": adminCodeText}, want: []string{adminCodeText}, required: []string{"code"}},
		"authStepUpCode":           {cookie: session, body: map[string]string{"code": "345678"}, want: []string{"345678"}},
		"authTOTPFinish":           {cookie: session, body: map[string]string{"ticket": "tk-totp", "code": "456789", "current_code": "567890"}, want: []string{"tk-totp", "456789", "567890"}, required: []string{"ticket"}},
	}
	for _, rt := range h.Routes() {
		// A proof's code reaches account inside an opaque proof value,
		// which a recorder cannot read.
		if rt.Request == nil || rt.Request == reflect.TypeFor[accesshttp.SecondFactorProof]() || rt.Request == reflect.TypeFor[accesshttp.FactorRemovalRequest]() {
			continue
		}
		holds := false
		for f := range rt.Request.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			holds = holds || slices.Contains(secretKeys, name)
		}
		if _, ok := cases[rt.Name]; holds != ok {
			t.Errorf("%s: holds a secret field %v, has a case %v", rt.Name, holds, ok)
		}
	}
	return h, fake, cases
}

// serveSecret sends body to rt as tc's caller would.
func serveSecret(t *testing.T, rt accesshttp.Route, tc secretCase, body map[string]string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(rt.Method, "https://app.example.com"+rt.Path, strings.NewReader(string(raw)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://app.example.com")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if tc.cookie != nil {
		r.AddCookie(tc.cookie)
	}
	rt.Handler.ServeHTTP(httptest.NewRecorder(), r)
}

func (a *recordingAccount) received(op string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.got[op])
}

func TestHandlerWrapsSecrets(t *testing.T) {
	h, fake, cases := secretsFixture(t, func(e access.Error) { t.Errorf("refused: %+v", e) })
	for _, rt := range h.Routes() {
		tc, ok := cases[rt.Name]
		if !ok {
			continue
		}
		t.Run(rt.Name, func(t *testing.T) {
			serveSecret(t, rt, tc, tc.body)
			if got := fake.received(rt.Name); !slices.Equal(got, tc.want) {
				t.Errorf("account received %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRequiredSecretMissing(t *testing.T) {
	var mu sync.Mutex
	var refused []access.Error
	h, fake, cases := secretsFixture(t, func(e access.Error) {
		mu.Lock()
		defer mu.Unlock()
		refused = append(refused, e)
	})
	for _, rt := range h.Routes() {
		for _, field := range cases[rt.Name].required {
			tc := cases[rt.Name]
			for _, variant := range []string{"absent", "empty"} {
				t.Run(rt.Name+"_"+field+"_"+variant, func(t *testing.T) {
					body := maps.Clone(tc.body)
					delete(body, field)
					if variant == "empty" {
						body[field] = ""
					}
					mu.Lock()
					before := len(refused)
					mu.Unlock()
					serveSecret(t, rt, tc, body)
					mu.Lock()
					got := slices.Clone(refused[before:])
					mu.Unlock()
					if len(got) != 1 || got[0].Code != access.CodeInvalidBody || got[0].Status != http.StatusBadRequest || got[0].Reason != "" || len(got[0].Fields) != 1 || got[0].Fields[0].Path != field || got[0].Fields[0].Code != "required" {
						t.Errorf("refusals %+v, want one 400 invalid_body naming %s", got, field)
					}
					if calls := fake.received(rt.Name); len(calls) != 0 {
						t.Errorf("account received %q, want no call", calls)
					}
				})
			}
		}
	}
}
