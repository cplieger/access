package accesshttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/internal/printcheck"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
)

const (
	printingSealerKey    = "printing-inventory-sealer-key-32"
	printingClientSecret = "printing-inventory-oidc-client-secret"
	printingFailureKey   = "printing-inventory-failure-key-3"
	printingPassword     = "printing-inventory-known-password"
	printingToken        = "printing-inventory-known-token-text"
)

// inventoryRow is one value of the printing inventory, held through a
// pointer, and the texts no printer of it may show.
type inventoryRow struct {
	ptr     any
	name    string
	secrets []string
}

func row(name string, ptr any, secrets ...string) inventoryRow {
	return inventoryRow{name: name, ptr: ptr, secrets: secrets}
}

// leaked reports whether got holds text in a form printcheck.Leak names or
// as decimal bytes, the form fmt gives a []byte it reaches by reflection
// under a verb a pointer does not take (%s and %q of a masked value's
// pointer print the pointed-to bytes through %v).
func leaked(got, text string) bool {
	decimal := make([]string, len(text))
	for i := range len(text) {
		decimal[i] = strconv.Itoa(int(text[i]))
	}
	return printcheck.Leak(got, text) || strings.Contains(got, strings.Join(decimal, " "))
}

// renderings returns v printed through every in-module printer, keyed by
// route. %p is built at run time, so go vet's printf check sees no
// constant pairing of %p with a non-pointer.
func renderings(v any) map[string]string {
	out := make(map[string]string)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		out[verb] = fmt.Sprintf(verb, v)
	}
	out["%p"] = fmt.Sprintf("%"+"p", v)
	var text, js bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("row", "v", v)
	slog.New(slog.NewJSONHandler(&js, nil)).Info("row", "v", v)
	out["slog.TextHandler"], out["slog.JSONHandler"] = text.String(), js.String()
	b, err := json.Marshal(v)
	out["json.Marshal"] = string(b)
	if err != nil {
		out["json.Marshal"] = err.Error()
	}
	return out
}

// inventoryAllow is the inventory's one reviewed allow-list: every field
// of a row's type graph that can carry text and is not a masked type.
func inventoryAllow(t *testing.T) printcheck.Allow {
	t.Helper()
	m := reflect.TypeFor[access.Hash]().Field(1).Type
	if m.String() != "*access.masked" {
		t.Fatalf("access.Hash's second field is %s, want *access.masked", m)
	}
	return printcheck.Allow{
		Masked: []reflect.Type{reflect.TypeFor[masked.Secret](), reflect.TypeFor[access.Hash](), m.Elem()},
		// Each has its own printing test or holds no secret: the caller's
		// transport and logger, times and addresses, the Authenticator and
		// Limiter (whose Sealer is a row of its own), and a pending
		// ceremony's public challenge state.
		Types: []string{
			"time.Time", "netip.Addr", "http.Client", "slog.Logger",
			"access.Authenticator", "ratelimit.Limiter", "wiring.Ceremony",
		},
		Fields: []string{
			"access.User.Username", "access.User.DisplayName", "access.User.OIDCName", "access.User.Rights",
			// The user handle a passkey ceremony sends to every authenticator.
			"access.User.WebAuthnHandle", "access.User.Away",
			// Sealed, as access.TOTP.Sealed is.
			"wiring.OIDCKey.Sealed",
			"access.Session.ID", "access.Session.AuthMethod", "access.Session.Label",
			"access.Session.LastIP", "access.Session.BrowserID", "access.Browser.ID", "access.Browser.UserAgent", "access.Browser.LastIP", "access.Session.UserAgent",
			"access.Key.KeyPrefix", "access.Key.KeySuffix", "access.Key.Label", "access.Key.LineageIDs", "access.Key.Rights",
			"access.GeneratedKey.DisplayPrefix", "access.GeneratedKey.DisplaySuffix",
			"access.OneTimeToken.Purpose", "access.OneTimeToken.Rights", "access.OneTimeToken.Username", "access.OneTimeToken.ID",
			// A session ID names a session; using one still needs its token.
			"access.Principal.SessionID", "access.Principal.Method", "access.Principal.Rights",
			"access.Principal.KeyLabel",
			"access.OIDCIdentity.Issuer", "access.OIDCIdentity.Subject", "access.Maker.Name",
			"oidc.Config.IssuerURL", "oidc.Config.ClientID", "oidc.Config.RedirectURL", "oidc.Config.Name", "oidc.Config.Scopes",
			// The discovered public endpoints and algorithm rows, and the key
			// set: the jwks_uri and the public keys fetched from it.
			"oidc.Provider.endpoint", "oidc.Provider.userInfo", "oidc.Provider.algs", "oidc.Provider.claimScopes", "oidc.Provider.keys",
			// The SHA-256 of the issuer, client ID and redirect URL above.
			"oidc.Provider.binding",
			"account.Rotation.ID", "account.OIDCOutcome.Redirect",
			"account.Client.Host", "account.Client.Origin", "account.Client.OriginHeader", "account.Client.UserAgent",
			"account.Credentials.Username", "account.SetupPassword.Username",
			"account.ListedToken.IssuerLineage",
			// An invite's ID names it; using it still needs its token.
			"account.IssuedToken.ID",
			// The app's name in an authenticator, shown in every otpauth URI.
			"account.TOTPConfig.Issuer",
			// A pending sign-in's step and methods are its public answer;
			// the digest and the matched recovery code's key are HashKeys,
			// which show no more than the Hash.
			"account.ticket.next", "account.ticket.methods", "accesshttp.TokenView.Mail", "account.ListedToken.Mail", "account.inviteMails.of", "account.ticket.sentTo", "account.ByLink.Username", "account.AddressWaiting.Address", "account.digitsFor.from", "account.digitsFor.session", "account.ticket.digest", "account.ticket.recovered",
			// Step 1's page: a scheme, a host and an optional port.
			"account.ticket.page",
			// A passkey add's held proof keeps the asserted passkey's
			// credential ID and public key and the relying party ID it was
			// verified for, which the relying party sees in every ceremony.
			"wiring.PasskeyAssertion.CredentialID", "wiring.PasskeyAssertion.PublicKey", "account.heldProof.rpID",
			// A draft's creation path is a public route's name for it.
			"account.draftOf.via",
			// setup_choice names an export to import (its name, digest and
			// mode); it holds no credential.
			"account.SetupPassword.Choice", "account.draftOf.choice",
			// A session ID names a session; only its token signs in.
			"account.pending.sessionID",
			// A sign-in method's readiness names the method and a fixed cause.
			"account.MethodReady.Method", "account.MethodReady.Cause",
			"account.Pending.Next", "account.Pending.Methods",
			// The app's store, policy, Argon2 hasher and first-owner hook behind their interfaces,
			// and the app's rights as a form shows them.
			// Which tasks were solved, by their numbers.
			"signinproof.Maker.used",
			"account.Service.store", "account.Service.policy", "account.Service.mailer", "account.hashShares.h", "account.Service.firstOwner",
			"account.Right.Name", "account.Right.Label", "account.Right.Allows",
			// A ceremony ID names a pending entry; finishing it still needs
			// the authenticator's signature.
			"account.pendingEntry.id", "account.pendingCache.byID",
			// What names a secret a browser was shown gives it to nobody who may
			// not begin that account's enrolment, and the secret itself is masked.
			"account.shownSecrets.byName", "account.shownSecrets.byOwner",
			// The SHA-256 of a used sign-in ceremony's public state; a
			// sign-in still needs the authenticator's signature.
			"account.loginKey.used",
			// A draft's or a setup ceremony's owner is the HashKey of the
			// token it spends, which shows no more than the Hash.
			"account.owner.token",
			// The SHA-256 of a user ID or a typed username, the limiter's
			// account key.
			"ratelimit.Account.digest",
			// The ID of a known browser's row, which its owner sees in their
			// list; to count as that browser still needs its cookie.
			"ratelimit.Binding.browser", "ratelimit.Attempt.Browser",
			// The account lock's keys: failure-record names, each kept
			// only while its verifier runs.
			"keylock.Set[string].m",
			"accesshttp.TokenView.Purpose", "accesshttp.TokenView.Rights", "accesshttp.TokenView.Username", "accesshttp.TokenView.ID", "accesshttp.TokenView.IssuerLineage",
		},
	}
}

// inventory builds every row of the printing inventory from its producer
// where one exists, holding known secrets.
func inventory(t *testing.T) []inventoryRow {
	t.Helper()
	sealer := sealed.New([32]byte([]byte(printingSealerKey)))
	if _, err := sealer.Seal("printing", []byte("payload"), time.Hour); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	e := newEnv(t, envOptions{edit: func(c *account.Config) { c.FailureKey = []byte(printingFailureKey) }})
	setupToken, err := e.svc.IssueSetupToken(t.Context(), account.OutOfBand("test"), 0)
	if err != nil {
		t.Fatalf("IssueSetupToken: %v", err)
	}
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{URL: testIssuer, ClientSecret: printingClientSecret})
	ocfg := oidc.Config{
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: masked.NewSecret(printingClientSecret),
		RedirectURL: testCallback, HTTPClient: idp.Client(), Name: "Authelia",
	}
	provider, err := oidc.NewProvider(t.Context(), ocfg)
	if err != nil {
		t.Fatalf("oidc.NewProvider: %v", err)
	}
	e.provider.Store(provider)
	e.signInFlow(t, newBrowser(t), idp, "")

	e.createUser(t, "root@home", adminRights)
	e.createUser(t, "alice@home", userRights)
	alice := e.user(t, "alice@home")
	if _, err := completed(e.svc.PasswordLogin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, account.Credentials{Username: "alice@home", Password: masked.NewSecret(printingPassword)})); err == nil {
		t.Fatal("PasswordLogin with a wrong password succeeded")
	}
	signed, err := completed(e.svc.PasswordLogin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, account.Credentials{Username: "alice@home", Password: masked.NewSecret(testPassword)}))
	if err != nil {
		t.Fatalf("PasswordLogin: %v", err)
	}
	cookie := e.cookie(signed.Token)
	principal := e.principal(t, cookie)
	issued, err := e.svc.StepUpPassword(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t), Device: signed.DeviceCookie}, principal, masked.NewSecret(testPassword), "")
	if err != nil {
		t.Fatalf("StepUpPassword: %v", err)
	}
	created := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
	keyPrincipal := e.keyPrincipal(t, created.Plaintext)
	invite, err := e.svc.CreateInvite(t.Context(), e.principal(t, e.sessionCookie(t, "root@home")), account.NewUser{Username: "invitee@home", Rights: userRights}, 0, account.DeliverLink)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	listed, err := e.svc.Tokens(t.Context(), e.principal(t, e.sessionCookie(t, "root@home")))
	if err != nil || len(listed) == 0 {
		t.Fatalf("Tokens = %d, %v, want the live invite", len(listed), err)
	}
	view := tokenView(&listed[0])

	generated, err := access.GenerateAPIKey("ak_")
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	sessionPlain, sessionHash := access.GenerateSessionToken()
	opaquePlain, opaqueHash := access.GenerateOpaqueToken()
	otPlain, ot := access.NewOneTimeToken(access.PurposeInvite, time.Hour, time.Now())
	byToken := access.SessionHash(printingToken)
	byKey := access.APIKeyHash(printingToken)
	principalHash := principal.SessionTokenHash()
	hashed, err := e.hasher.Hash(t.Context(), printingPassword)
	if err != nil {
		t.Fatalf("Hasher.Hash: %v", err)
	}
	nextPlain, nextHash := access.GenerateSessionToken()
	rotation := account.Rotation{ID: signed.Session.ID, ExpectHash: signed.Session.TokenHash, Next: access.Session{ID: "next", TokenHash: nextHash}, UserID: alice.ID}
	outcome := account.OIDCOutcome{Issued: issued, SignedIn: signed, Kind: account.OutcomeSignedIn}
	client := account.Client{Secure: true, Host: "app.example.com", Origin: testOriginOf(t), UserAgent: "test", Device: signed.DeviceCookie}
	pw, tok := masked.NewSecret(printingPassword), masked.NewSecret(printingToken)
	attempt := ratelimit.Attempt{IP: ratelimit.IPKey(netip.MustParseAddr("192.0.2.1")), Browser: signed.Session.BrowserID, Account: ratelimit.UserKey(alice.ID)}
	browsers, err := accesstest.Direct(e.mem).BrowsersByUserID(t.Context(), alice.ID)
	if err != nil || len(browsers) == 0 {
		t.Fatalf("BrowsersByUserID = %+v, %v, want the signed-in browser", browsers, err)
	}
	pendingLogin := account.LoginResult{Pending: &account.Pending{Ticket: masked.NewSecret(printingToken), Next: account.NextSecondFactor, Methods: []access.Method{access.MethodTOTP}}}

	return []inventoryRow{
		row("access.User", alice, alice.PasswordHash.Reveal(), testPassword),
		row("access.Session", &signed.Session, signed.Session.TokenHash.Reveal(), signed.Token.Reveal()),
		row("access.Key", &created.Key, created.Key.KeyHash.Reveal(), created.Plaintext.Reveal()),
		row("access.OneTimeToken", &ot, ot.Hash.Reveal(), otPlain.Reveal()),
		row("access.Principal session", &principal, principalHash.Reveal(), cookie.Value),
		row("access.Principal key", &keyPrincipal, created.Key.KeyHash.Reveal(), created.Plaintext.Reveal()),
		row("access.GeneratedKey", &generated, generated.Plaintext.Reveal(), generated.Hash.Reveal()),
		row("SessionHash", &byToken, byToken.Reveal(), printingToken),
		row("GenerateSessionToken hash", &sessionHash, sessionHash.Reveal(), sessionPlain.Reveal()),
		row("GenerateSessionToken plaintext", &sessionPlain, sessionPlain.Reveal()),
		row("APIKeyHash", &byKey, byKey.Reveal(), printingToken),
		row("GenerateOpaqueToken hash", &opaqueHash, opaqueHash.Reveal(), opaquePlain.Reveal()),
		row("GenerateOpaqueToken plaintext", &opaquePlain, opaquePlain.Reveal()),
		row("Principal.SessionTokenHash", &principalHash, principalHash.Reveal(), cookie.Value),
		row("Hasher.Hash", &hashed, hashed.Reveal(), printingPassword),
		row("sealed.Sealer", sealer, printingSealerKey),
		row("oidc.Provider", provider, printingClientSecret),
		row("oidc.Config", &ocfg, printingClientSecret),
		row("account.Rotation", &rotation, signed.Session.TokenHash.Reveal(), nextHash.Reveal(), nextPlain.Reveal()),
		row("account.SignedIn", &signed, signed.Token.Reveal(), signed.DeviceCookie.Reveal(), signed.Session.TokenHash.Reveal()),
		row("account.Issued", &issued, issued.Token.Reveal(), issued.DeviceCookie.Reveal(), issued.Session.TokenHash.Reveal()),
		row("account.OIDCOutcome", &outcome, issued.Token.Reveal(), signed.Token.Reveal(), signed.DeviceCookie.Reveal()),
		row("account.CreatedKey", &created, created.Plaintext.Reveal(), created.Key.KeyHash.Reveal()),
		row("account.Client", &client, signed.DeviceCookie.Reveal()),
		row("account.Credentials", &account.Credentials{Password: pw, Username: "alice@home", SolvedTask: tok}, printingPassword, printingToken),
		row("account.SetupPassword", &account.SetupPassword{Token: tok, Password: pw, Username: "alice@home"}, printingPassword, printingToken),
		row("account.AcceptInvite", &account.AcceptInvite{Token: tok, Password: pw}, printingPassword, printingToken),
		row("account.Service", e.svc, printingFailureKey),
		row("IssueSetupToken", &setupToken, setupToken.Reveal()),
		row("CreateInvite", &invite, invite.Plaintext.Reveal()),
		row("NewOneTimeToken plaintext", &otPlain, otPlain.Reveal()),
		row("ratelimit.Attempt", &attempt, signed.DeviceCookie.Reveal()),
		row("access.Browser", &browsers[0], signed.DeviceCookie.Reveal(), browsers[0].TokenHash.Reveal()),
		row("account.LoginResult", &pendingLogin, pendingLogin.Pending.Ticket.Reveal()),
		row("account.ListedToken", &listed[0], listed[0].Token.Hash.Reveal(), invite.Plaintext.Reveal()),
		row("TokenView", &view, listed[0].Token.Hash.Reveal(), invite.Plaintext.Reveal()),
	}
}

func TestPrintingInventory(t *testing.T) {
	rows := inventory(t)
	t.Run("routes", func(t *testing.T) {
		for _, r := range rows {
			for _, s := range r.secrets {
				if s == "" {
					t.Fatalf("%s: an empty secret; the row's producer gave no value", r.name)
				}
			}
			value := reflect.ValueOf(r.ptr).Elem().Interface()
			for form, v := range map[string]any{"pointer": r.ptr, "value": value} {
				for route, got := range renderings(v) {
					for _, s := range r.secrets {
						if leaked(got, s) {
							t.Errorf("%s by %s through %s printed a secret: %s", r.name, form, route, got)
						}
					}
				}
			}
		}
	})
	t.Run("type_graph", func(t *testing.T) {
		roots := make([]reflect.Type, 0, len(rows))
		for _, r := range rows {
			roots = append(roots, reflect.TypeOf(r.ptr))
		}
		for _, line := range printcheck.Unmasked(inventoryAllow(t), roots...) {
			t.Error(line)
		}
	})
	t.Run("requests", checkRequestLogs)
}

// failingActivity is a store whose activity and key-use writes fail, so
// the verifiers log their failed-write WARN.
type failingActivity struct{ account.Store }

func (s failingActivity) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.Store.Update(ctx, func(tx account.Tx) error { return fn(failingActivityTx{tx}) })
}

type failingActivityTx struct{ account.Tx }

var errActivityWrite = errors.New("activity write failed")

func (failingActivityTx) UpdateSessionActivity(context.Context, access.Hash, access.SessionActivity) error {
	return errActivityWrite
}

func (failingActivityTx) TouchAPIKey(context.Context, int64, access.Hash, time.Time) error {
	return errActivityWrite
}

// checkRequestLogs sends requests carrying a known password, session
// token, API key and OIDC client secret, refused and accepted, through
// paths that log at DEBUG, WARN and ERROR with every logger of the stack
// recording, and requires that no record's message or attribute holds any
// of them.
func checkRequestLogs(t *testing.T) {
	t.Helper()
	logger, logs := capture.New()
	breachDown := &atomic.Bool{}
	e := newEnv(t, envOptions{
		authn:  func(_ *env, c *access.Config) { c.Logger = logger },
		limits: func(c *ratelimit.Config) { c.Logger = logger },
		edit:   func(c *account.Config) { c.Logger = logger },
		store:  func(m accesstest.DirectStore) account.Store { return failingActivity{m} },
		rules: func(r *account.Rules) {
			if breachDown.Load() {
				r.Breach = account.BreachFailOpen
			}
		},
	})
	e.createUser(t, "alice@home", userRights)
	unknownKey, err := access.GenerateAPIKey("ak_")
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	cookie := e.storedSession(t, "alice@home", 0, 10*time.Minute)
	key := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
	secrets := []string{
		testPassword, newPassword, printingPassword, printingToken, printingClientSecret,
		cookie.Value, access.SessionHash(cookie.Value).Reveal(),
		key.Plaintext.Reveal(), key.Key.KeyHash.Reveal(), unknownKey.Plaintext.Reveal(),
	}

	me := e.route(t, "authMe")
	do(me, request(me, "", cookie))
	do(me, request(me, "", &http.Cookie{Name: cookie.Name, Value: printingToken}))
	for _, k := range []masked.Secret{key.Plaintext, unknownKey.Plaintext} {
		do(me, withBearer(request(me, ""), k))
	}
	breachDown.Store(true)
	do(e.route(t, "authPasswordSet"), e.post(t, "authPasswordSet", passwordSetBody(t, testPassword, newPassword), cookie))
	breachDown.Store(false)
	// A step-up that succeeds rotates the session, so it runs after every
	// request the cookie authenticates.
	login, stepUp := e.route(t, "authLoginPassword"), e.route(t, "authStepUpPassword")
	for _, password := range []string{printingPassword, testPassword} {
		do(stepUp, request(stepUp, jsonBody(t, PasswordRequest{Password: password}), cookie))
		do(login, request(login, jsonBody(t, LoginRequest{Username: "alice@home", Password: password})))
	}
	for _, clientSecret := range []string{printingClientSecret, "printing-inventory-other-client-secret"} {
		idp := accesstest.NewIdP(t, accesstest.IdPOptions{URL: testIssuer, ClientSecret: clientSecret})
		p, err := oidc.NewProvider(t.Context(), oidc.Config{
			IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: masked.NewSecret(printingClientSecret),
			RedirectURL: testCallback, HTTPClient: idp.Client(), Name: "Authelia",
		})
		if err != nil {
			t.Fatalf("oidc.NewProvider: %v", err)
		}
		e.provider.Store(p)
		e.signInFlow(t, newBrowser(t), idp, "")
	}

	levels := map[slog.Level]int{}
	for _, rec := range []*capture.Recorder{logs, e.logs} {
		for _, r := range rec.Records("") {
			levels[r.Level]++
		}
	}
	for _, text := range printcheck.Records(t, logs, e.logs) {
		for _, s := range secrets {
			if leaked(text, s) {
				t.Errorf("a log record holds a request secret: %s", text)
			}
		}
	}
	if levels[slog.LevelWarn] == 0 || levels[slog.LevelError] == 0 {
		t.Errorf("records by level %v, want a WARN and an ERROR among them", levels)
	}
}
