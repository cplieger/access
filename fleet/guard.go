// Package fleet is access's adapter onto httpwire: a [Guard] that admits
// each row of an app's table through access's gate, and the catalog entries
// of the codes it answers.
package fleet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/fleet/internal/policy"
	"github.com/cplieger/go/httpwire"
)

// The table schemes a Guard admits by, which [Guard.Schemes] declares: a
// row admitting a session lists SchemeSession, one admitting a key
// SchemeKey.
const (
	SchemeSession = policy.SchemeSession
	SchemeKey     = policy.SchemeKey
)

// Config configures a [Guard].
type Config struct {
	// Accounts is the app's account service; required. Its Authenticator
	// reads each credential, and it decides a recent sign-in.
	Accounts *account.Service
	// Allow decides a Scoped row, a Key row with a Scope and a session on a
	// session-only row with a Scope; nil is gate.Config.Allow's default.
	Allow func(p access.Principal, scope string) bool
	// Audit receives the gate's audit event of each refusal Admit, Person
	// and Refused record, with the request Admit was given: httpwire's
	// bodiless copy, headers included. A Refused call on a request no
	// Guard admitted hands the request Refused was given. Nil is none.
	Audit func(r *http.Request, e access.AuditEvent)
	// Logger receives the gate's log lines and the Guard's; nil is
	// slog.Default() at each call.
	Logger *slog.Logger
	// Scopes are every Scope the app's rows name, which a shape lists where
	// Allow passes them; at most 12, each in the code grammar, none twice.
	Scopes []string
}

// Guard admits each row of an httpwire table through access's gate, but a
// Public row, which reads no credential. Build it with [New]; it is an
// httpwire.Guard, ShapeGuard, PersonGuard and RefusalAuditor.
type Guard struct {
	authn  *access.Authenticator
	allow  func(access.Principal, string) bool
	gates  sync.Map // gate.Route to its *gate.Gate
	cfg    Config
	scopes []string // Config.Scopes, sorted
}

var _ httpwire.Guard = (*Guard)(nil)

// New builds a Guard over cfg. It refuses a nil Config.Accounts and
// Config.Scopes outside its rules.
func New(cfg Config) (*Guard, error) {
	if cfg.Accounts == nil {
		return nil, errors.New("fleet: New: nil Config.Accounts")
	}
	scopes, err := policy.Scopes(cfg.Scopes)
	if err != nil {
		return nil, fmt.Errorf("fleet: New: Config.Scopes: %w", err)
	}
	g := &Guard{cfg: cfg, authn: cfg.Accounts.Authenticator(), allow: cfg.Allow, scopes: scopes}
	if g.allow == nil {
		g.allow = defaultAllow
	}
	return g, nil
}

// defaultAllow is gate.Config.Allow's nil default, which gate does not
// export.
func defaultAllow(p access.Principal, scope string) bool { //nolint:gocritic // hugeParam: Config.Allow's signature
	return p.IsSession() || (p.IsAPIKey() && p.HasScope(scope))
}

// Schemes are the Table.Schemes a Guard admits by: SchemeSession, the
// Authenticator's session cookie, and SchemeKey, the Bearer API key. A
// table leaves out the one none of its rows lists, since httpwire refuses
// a scheme no row accepts.
func (g *Guard) Schemes() []httpwire.Scheme {
	c := g.authn.Cookie()
	return []httpwire.Scheme{
		{Name: SchemeSession, Kind: httpwire.SchemeAPIKeyCookie, Param: c.CookieName()},
		{Name: SchemeKey, Kind: httpwire.SchemeBearer},
	}
}

// Principal is the access principal a Guard admitted the request ctx
// belongs to, a copy the caller may change; false on a Public row and
// outside a request a Guard admitted.
func Principal(ctx context.Context) (access.Principal, bool) {
	x, ok := httpwire.PrincipalOf(ctx).Ext().(ext)
	if !ok {
		return access.Principal{}, false
	}
	return clonePrincipal(&x.p), true
}

// ext is a Guard principal's Ext: the gate request that admitted it,
// which Person refuses it through, and its access principal, which
// Principal answers a clone of.
type ext struct {
	gate *http.Request
	p    access.Principal
}

func clonePrincipal(p *access.Principal) access.Principal {
	q := *p
	q.User, q.Scopes = p.User.Clone(), slices.Clone(p.Scopes)
	return q
}

func (g *Guard) log() *slog.Logger {
	if g.cfg.Logger != nil {
		return g.cfg.Logger
	}
	return slog.Default()
}
