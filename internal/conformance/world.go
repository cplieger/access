package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/webauthn"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/sealed"
)

const (
	// rpID is the relying party ID, which every listener's origin is
	// reached under.
	rpID = "localhost"

	singleOwner = "single_owner"
	multiUser   = "multi_user"

	password = "correct-horse-battery-staple-9" // gitleaks:allow (test fixture password)
)

const rightRead = "read"

// What people may do in this app: read, make keys, manage users.
var (
	userRights  = []string{rightRead, access.RightAPIKeys}
	adminRights = []string{rightRead, access.RightUsers, access.RightAPIKeys}
	everyRight  = append(slices.Clone(adminRights), access.RightSignIn, access.RightBackups) // on an owner's key
)

var quiet = slog.New(slog.DiscardHandler)

// fastParams is OWASP's lightest Argon2id row, the floor NewHasher keeps.
var fastParams = access.Argon2Params{Memory: 7168, Iterations: 5, Parallelism: 1, SaltLength: 16, KeyLength: 32}

// spec is one listener's world: its policy, its transport and its client
// resolver.
type spec struct {
	name   string
	policy string
	origin string
	// rpOrigin is origin under the relying party ID, which no IP literal is.
	rpOrigin string
	tls      bool
	loopback bool
}

// host serves the current world, which /__control/reset replaces.
type host struct {
	ctx     context.Context
	current atomic.Pointer[world]
	spec    spec
}

func newHost(ctx context.Context, sp spec) (*host, error) {
	h := &host{ctx: ctx, spec: sp}
	w, err := newWorld(ctx, sp, resetRequest{Owner: true})
	if err != nil {
		return nil, err
	}
	h.current.Store(w)
	return h, nil
}

func (h *host) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/__control/") {
		h.control(rw, r)
		return
	}
	h.current.Load().mux.ServeHTTP(rw, r)
}

// world is one app: a Service over a MemStore and its accesshttp routes on
// a mux as an app mounts them.
type world struct {
	mem     accesstest.DirectStore
	authn   *access.Authenticator
	svc     *account.Service
	limiter *ratelimit.Limiter
	mux     *http.ServeMux
	sealer  *sealed.Sealer
	hasher  *access.Hasher
	// snapshot is the last /__control/snapshot's holdings; it lives as
	// long as the world, so a reset leaves nothing behind.
	snapshot atomic.Pointer[holdings]
}

func newWorld(ctx context.Context, sp spec, o resetRequest) (*world, error) {
	name := sp.policy
	if o.Policy != "" {
		name = o.Policy
	}
	var pol account.Policy
	switch name {
	case singleOwner:
		pol = account.SingleOwnerPolicy{}
	case multiUser:
		pol = account.RightsPolicy{}
	default:
		return nil, errUnknownPolicy
	}
	w := &world{mem: accesstest.Direct(accesstest.NewMemStore()), sealer: sealed.NewEphemeral()}
	cfg := access.Config{Bypass: func() bool { return o.Bypass }, Logger: quiet}
	if sp.loopback {
		cfg.ClientAddr = loopbackAddr
	}
	authn, err := access.New(w.mem, cfg)
	if err != nil {
		return nil, err
	}
	w.authn = authn
	if w.hasher, err = access.NewHasher(access.HasherConfig{Params: fastParams, Wait: time.Second}); err != nil {
		return nil, err
	}
	lcfg := ratelimit.DefaultConfig()
	if w.limiter, err = ratelimit.New(ctx, lcfg); err != nil {
		return nil, err
	}
	rp, err := webauthn.New(webauthn.RPConfig{ID: rpID, DisplayName: "Conformance", Origins: []string{sp.rpOrigin}})
	if err != nil {
		return nil, err
	}
	if o.Owner {
		if ownerErr := w.createUser(ctx, "root", adminRights, true); ownerErr != nil {
			return nil, ownerErr
		}
	}
	w.svc, err = account.New(ctx, account.Config{
		Store: w.mem, Policy: pol, Authenticator: authn, Hasher: w.hasher, Limiter: w.limiter,
		TOTP: account.TOTPConfig{Sealer: w.sealer, Issuer: "Conformance"},
		Rules: func(context.Context, account.Tx) (account.Rules, error) {
			return account.Rules{
				Passkeys:           webauthn.Method(rp),
				SetupTokenRequired: func(context.Context, account.Client) bool { return false },
			}, nil
		},
		Rights: []account.Right{
			{Name: rightRead, Label: "Read", Allows: "Read everything."},
			{Name: access.RightUsers},
			{Name: access.RightAPIKeys},
			{Name: access.RightSignIn},
			{Name: access.RightBackups},
		},
		Logger: quiet,
	})
	if err != nil {
		return nil, err
	}
	h, err := accesshttp.New(accesshttp.Config{
		Account: w.svc, Errors: writeError, Logger: quiet,
		Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc", SignInPath: "/signin",
		Pages: accesshttp.AccountPages{ChangePassword: "/account/password"},
	})
	if err != nil {
		return nil, err
	}
	w.mux = http.NewServeMux()
	for path, handler := range accesshttp.ByPath(h.Routes()) {
		w.mux.Handle(path, handler) // the README's mount
	}
	return w, nil
}

func (w *world) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = w.svc.Shutdown(ctx)
	_ = w.limiter.Shutdown(ctx)
}

// writeError is the envelope configuration.md shows: code, detail, reason
// and fields at the top level.
func writeError(w http.ResponseWriter, _ *http.Request, e access.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(struct {
		Code   errcode.Code       `json:"code"`
		Detail string             `json:"detail"`
		Reason string             `json:"reason,omitempty"`
		Fields []access.FieldView `json:"fields,omitempty"`
	}{e.Code, e.Detail, e.Reason, access.FieldViews(e.Fields)})
}

// loopbackAddr is configuration.md's resolver for an app serving a
// loopback origin: Secure over TLS, or for a direct loopback peer whose
// Host is one of the hosts the W3C Secure Contexts specification treats
// as potentially trustworthy.
func loopbackAddr(r *http.Request) access.ClientAddr {
	c := access.ClientAddr{Secure: r.TLS != nil}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		c.Peer = ap.Addr().Unmap()
	}
	c.Direct = true
	for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Real-Ip", "X-Forwarded-Proto"} {
		if len(r.Header.Values(name)) > 0 { // present, an empty value included
			c.Direct = false
		}
	}
	if c.Direct && c.Peer.IsLoopback() && trustworthyHost(r.Host) {
		c.Secure = true
	}
	return c
}

// trustworthyHost reports whether the hostname of a Host value is exactly
// localhost, an IPv4 literal in 127.0.0.0/8 or [::1].
func trustworthyHost(hostport string) bool {
	name := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		name = h
	}
	if name == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(name, "["), "]"))
	if err != nil {
		return false
	}
	return a == netip.IPv6Loopback() || (a.Is4() && a.IsLoopback())
}

func (w *world) createUser(ctx context.Context, name string, rights []string, owner bool) error {
	hash, err := w.hasher.Hash(ctx, password)
	if err != nil {
		return err
	}
	now := time.Now()
	u := &access.User{Username: name, PasswordHash: hash, Rights: rights, Enabled: true, Owner: owner, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: now, UpdatedAt: now}
	return w.mem.CreateUser(ctx, u)
}

func randomHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
