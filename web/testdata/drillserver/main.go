// Command drillserver is the homelab install the web client's drill runs
// against: accesshttp's routes on a plain HTTP port and a self-signed HTTPS
// port at one IP address, over a store kept on disk, with the admin socket
// as one JSON request and one JSON answer per line on stdin and stdout.
// Its first stdout line names both origins and the certificate.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesstest/fixturestore"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/totp"
)

const owner = "owner"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "drillserver:", err)
		os.Exit(1)
	}
}

// install is one start of the app.
type install struct {
	store  *fixturestore.Store
	svc    *account.Service
	dir    string
	offset atomic.Int64 // added to the account clock, so each code is a new step
	pwOff  atomic.Bool  // the app's own "password sign-in off" setting
}

func run() error {
	dir := flag.String("dir", "", "the store's directory, kept across restarts")
	plainAddr := flag.String("plain", "127.0.0.1:0", "the plain HTTP listener")
	tlsAddr := flag.String("tls", "127.0.0.1:0", "the HTTPS listener")
	rule := flag.Bool("require-second-factor", false, "Rules.RequireSecondFactor")
	offset := flag.Duration("clock-offset", 0, "added to the account clock at start, as the last start's advances left it")
	oidcDown := flag.Bool("oidc-down", false, "wire single sign-on to a provider whose discovery answers 503")
	flag.Parse()
	if *dir == "" {
		return errors.New("-dir is required")
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	slog.SetDefault(logger)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var lc net.ListenConfig
	plainLn, err := lc.Listen(ctx, "tcp", *plainAddr)
	if err != nil {
		return err
	}
	tlsLn, err := lc.Listen(ctx, "tcp", *tlsAddr)
	if err != nil {
		return err
	}
	plainOrigin := "http://" + plainLn.Addr().String()
	secureOrigin := "https://" + tlsLn.Addr().String()
	tcp, ok := tlsLn.Addr().(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("the HTTPS listener's address %v is not TCP", tlsLn.Addr())
	}
	cert, certPEM, err := selfSigned(tcp.IP)
	if err != nil {
		return err
	}

	in := &install{dir: *dir}
	in.offset.Store(int64(*offset))
	h, limiter, err := in.start(ctx, logger, secureOrigin, *rule, *oidcDown)
	if err != nil {
		return err
	}
	plainSrv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	tlsSrv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	go func() { _ = plainSrv.Serve(plainLn) }()
	go func() { _ = tlsSrv.ServeTLS(tlsLn, "", "") }()

	out := json.NewEncoder(os.Stdout)
	if err := out.Encode(map[string]string{"plain": plainOrigin, "https": secureOrigin, "ca": certPEM}); err != nil {
		return err
	}
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		//nolint:gosec // G117: the socket answers the temporary password it issued, as an admin socket does
		if err := out.Encode(in.command(ctx, lines.Bytes())); err != nil {
			return err
		}
	}
	// stdin closed: stop as a container stop does, so the next start reopens
	// the store's file.
	_ = plainSrv.Shutdown(ctx)
	_ = tlsSrv.Shutdown(ctx)
	return errors.Join(lines.Err(), in.svc.Shutdown(ctx), limiter.Shutdown(ctx), in.store.Close())
}

// fastParams is OWASP's lightest Argon2id row, so the drill's hundred wrong
// guesses run quickly.
var fastParams = access.Argon2Params{Memory: 7168, Iterations: 5, Parallelism: 1, SaltLength: 16, KeyLength: 32}

func (in *install) start(ctx context.Context, logger *slog.Logger, secureOrigin string, rule, oidcDown bool) (http.Handler, *ratelimit.Limiter, error) {
	store, err := fixturestore.Open(in.dir)
	if err != nil {
		return nil, nil, err
	}
	in.store = store
	authn, err := access.New(store, access.Config{Cookie: access.CookieConfig{Name: "drill_session"}})
	if err != nil {
		return nil, nil, err
	}
	hasher, err := access.NewHasher(access.HasherConfig{Params: fastParams})
	if err != nil {
		return nil, nil, err
	}
	limits := ratelimit.DefaultConfig()
	limits.Devices = access.NewEphemeralSealer()
	// Every request comes from one loopback address, the drill's stranger's too.
	for _, r := range []*ratelimit.Rate{&limits.IP, &limits.Account, &limits.Device, &limits.Request} {
		r.Limit = 10000
	}
	limiter, err := ratelimit.New(ctx, limits)
	if err != nil {
		return nil, nil, err
	}
	// The key is fixed so an enrolled authenticator app survives a restart.
	sealer, err := access.NewSealer([]byte("drill-totp-sealer-key-32-bytes!!"))
	if err != nil {
		return nil, nil, err
	}
	cfg := account.Config{
		Store:         store,
		Policy:        account.RolePolicy{},
		Authenticator: authn,
		Hasher:        hasher,
		Limiter:       limiter,
		Rules: func() account.Rules {
			return account.Rules{HTTPSOrigin: secureOrigin, RequireSecondFactor: rule, DisablePasswordLogin: in.pwOff.Load()}
		},
		Logger:     logger,
		FailureKey: []byte("drillserver-failure-key-32-bytes"),
		TOTP:       account.TOTPConfig{Sealer: sealer, Issuer: "Homelab"},
		Now:        func() time.Time { return time.Now().Add(time.Duration(in.offset.Load())) },
	}
	if oidcDown {
		lp, lpErr := oidc.NewLazyProvider(ctx, oidc.Config{
			IssuerURL: "https://idp.example", ClientID: "homelab", ClientSecret: access.NewSecret("drill-client-secret"),
			RedirectURL: secureOrigin + "/api/auth/oidc/callback", Name: "Authelia", Logger: logger,
			HTTPClient: &http.Client{Transport: unavailable{}},
		})
		if lpErr != nil {
			return nil, nil, lpErr
		}
		cfg.OIDC = oidc.Method(lp.Current)
	}
	svc, err := account.New(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	in.svc = svc
	routes, err := accesshttp.New(accesshttp.Config{
		Account:    svc,
		Errors:     writeError(logger),
		Audit:      audit(logger),
		Logger:     logger,
		Prefix:     "/api/auth",
		OIDCPrefix: "/api/auth/oidc",
		SignInPath: "/signin",
	})
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	rts := routes.Routes()
	for i := range rts {
		mux.Handle(rts[i].Method+" "+rts[i].Path, rts[i].Handler)
	}
	return mux, limiter, nil
}

// audit logs each event whole, so the drill's scan reads what Audit is handed.
func audit(logger *slog.Logger) func(*http.Request, access.AuditEvent) {
	return func(_ *http.Request, ev access.AuditEvent) {
		logger.Info("audit", "event", ev, "text", fmt.Sprintf("%+v", ev))
	}
}

// unavailable answers every request 503, as a provider that is down does.
type unavailable struct{}

func (unavailable) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody, Header: http.Header{}}, nil
}

// writeError renders a refusal as the client reads it and logs it whole,
// cause included, so the drill's scan reads what an ErrorWriter is handed.
func writeError(logger *slog.Logger) access.ErrorWriter {
	return func(w http.ResponseWriter, _ *http.Request, e access.Error) {
		cause := ""
		if e.Err != nil {
			cause = e.Err.Error()
		}
		logger.Info("refusal", "code", e.Code, "reason", e.Reason, "detail", e.Detail, "cause", cause)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(e.Status)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": string(e.Code), "reason": e.Reason, "detail": e.Detail})
	}
}

// command is one admin-socket request: {"op": ...} with its options.
type command struct {
	Op     string `json:"op"`
	Keep   bool   `json:"keep"`
	Enable bool   `json:"enable"`
}

// answer is the socket's reply: Error is "" on success.
type answer struct {
	Error    string `json:"error,omitempty"`
	Path     string `json:"path,omitempty"`
	Password string `json:"password,omitempty"`
	Offset   string `json:"offset,omitempty"`
	Now      int64  `json:"now,omitempty"`
}

var socket = account.OutOfBand("socket")

func (in *install) command(ctx context.Context, line []byte) answer {
	var c command
	if err := json.Unmarshal(line, &c); err != nil {
		return answer{Error: err.Error()}
	}
	switch c.Op {
	case "setup-token":
		path := filepath.Join(in.dir, "setup-token")
		if _, err := in.svc.IssueSetupTokenFile(ctx, socket, path, 0); err != nil {
			return answer{Error: err.Error()}
		}
		return answer{Path: path}
	case "advance":
		d := time.Duration(in.offset.Add(int64(totp.Period)))
		return answer{Now: time.Now().Add(d).Unix(), Offset: d.String()}
	case "password-off":
		in.pwOff.Store(true)
		return answer{}
	case "issue":
		return in.temporary(ctx, func(id int64) (account.IssuedTemporaryPassword, error) {
			return in.svc.SetTemporaryPassword(ctx, socket, id, account.TemporaryPasswordOptions{KeepSecondFactor: c.Keep})
		})
	case "recover":
		var rec account.OwnerRecovery
		if c.Enable {
			rec.EnablePassword = func(context.Context, account.Tx) error { in.pwOff.Store(false); return nil }
		}
		return in.temporary(ctx, func(id int64) (account.IssuedTemporaryPassword, error) {
			return in.svc.RecoverOwner(ctx, socket, id, rec)
		})
	}
	return answer{Error: "unknown op " + c.Op}
}

// temporary issues the owner a temporary password through issue; a refusal
// for password sign-in being off answers "password_login_disabled".
func (in *install) temporary(ctx context.Context, issue func(id int64) (account.IssuedTemporaryPassword, error)) answer {
	u, found, err := in.store.UserByUsername(ctx, owner)
	if err != nil || !found {
		return answer{Error: fmt.Sprintf("the owner: found %t, %v", found, err)}
	}
	got, err := issue(u.ID)
	switch {
	case errors.Is(err, account.ErrPasswordLoginDisabled):
		return answer{Error: "password_login_disabled"}
	case err != nil:
		return answer{Error: err.Error()}
	}
	return answer{Password: got.Password.Reveal()}
}

// selfSigned is the HTTPS port's certificate for ip, as a homelab app makes
// one at first start, and its PEM for the client to trust.
func selfSigned(ip net.IP) (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{ip},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}
