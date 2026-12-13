// Package fleet is access's adapter onto httpwire: a [Guard] that admits
// each row of an app's table through access's gate, and the catalog entries
// of the codes it answers.
package fleet

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/httpwire"
)

// The table schemes a Guard admits by, which [Guard.Schemes] declares: a
// row admitting a session lists SchemeSession, one admitting a key
// SchemeKey.
const (
	SchemeSession = "session"
	SchemeKey     = "key"
)

// Config configures a [Guard].
type Config struct {
	// Accounts is the app's account service; required. Its Authenticator
	// reads each credential, and it decides a recent sign-in.
	Accounts *account.Service
	// Allow decides a Scoped row, a Key row with a Scope and a session on a
	// session-only row with a Scope; nil is gate.Config.Allow's default.
	Allow func(p access.Principal, scope string) bool
	// Audit receives each audit event of the gate, with the request Admit
	// was given; nil is none.
	Audit func(r *http.Request, e access.AuditEvent)
	// Logger receives the gate's log lines and the Guard's; nil is
	// slog.Default() at each call.
	Logger *slog.Logger
}

// Guard admits each row of an httpwire table through access's gate. Build
// it with [New]; it is an httpwire.Guard.
type Guard struct {
	authn *access.Authenticator
	allow func(access.Principal, string) bool
	cfg   Config
	gates sync.Map // gate.Route to its *gate.Gate
}

var _ httpwire.Guard = (*Guard)(nil)

// New builds a Guard over cfg. It refuses a nil Config.Accounts.
func New(cfg Config) (*Guard, error) {
	if cfg.Accounts == nil {
		return nil, errors.New("fleet: New: nil Config.Accounts")
	}
	g := &Guard{cfg: cfg, authn: cfg.Accounts.Authenticator(), allow: cfg.Allow}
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
// table none of whose rows admits a key leaves SchemeKey out, since
// httpwire refuses a scheme no row accepts.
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

// ext is a Guard principal's Ext. Its type is unexported, so only
// Principal reads it, and each read is a clone.
type ext struct{ p access.Principal }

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
