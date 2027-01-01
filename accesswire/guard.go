// Package accesswire is access's adapter onto httpwire: a [Guard] that admits
// each row of an app's table through access's gate, and the catalog entries
// of the codes it answers.
package accesswire

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire/internal/policy"
	"github.com/cplieger/access/account"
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
	// reads each credential, it decides a recent sign-in, and a row's Scope
	// is a name of its account.Config.Rights.
	Accounts *account.Service
	// Audit receives the gate's audit event of each refusal Admit, Person
	// and Refused record, with the request Admit was given: httpwire's
	// bodiless copy, headers included. A Refused call on a request no
	// Guard admitted hands the request Refused was given. Nil is none.
	Audit func(r *http.Request, e access.AuditEvent)
	// Logger receives the gate's log lines and the Guard's; nil is
	// slog.Default() at each call.
	Logger *slog.Logger
}

// Guard admits each row of an httpwire table through access's gate, but a
// Public row, which reads no credential. Build it with [New]; it is an
// httpwire.HoldGuard, ShapeGuard, PersonGuard and RefusalAuditor.
type Guard struct {
	authn  *access.Authenticator
	gates  sync.Map // gate.Route to its *gate.Gate
	cfg    Config
	rights []string // the names of the app's rights, sorted
}

var _ httpwire.HoldGuard = (*Guard)(nil)

// CountsHolds tells httpwire that Admit counts what each session and key holds.
// A Public row that holds its connection has neither and needs
// httpwire.WithHold.
func (*Guard) CountsHolds() {}

// New builds a Guard over cfg. It refuses a nil Config.Accounts.
func New(cfg Config) (*Guard, error) {
	if cfg.Accounts == nil {
		return nil, errors.New("accesswire: New: nil Config.Accounts")
	}
	g := &Guard{cfg: cfg, authn: cfg.Accounts.Authenticator()}
	for _, r := range cfg.Accounts.Rights() {
		g.rights = append(g.rights, r.Name)
	}
	// What certain people have in a session of their own, whatever the app lists.
	g.rights = append(g.rights, access.RightOwner, access.RightSignIn, access.RightBackups)
	slices.Sort(g.rights)
	g.rights = slices.Compact(g.rights)
	return g, nil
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

// ext is a Guard principal's Ext: the Guard and the gate request that
// admitted it, which Person refuses it through, and its access principal,
// which Principal answers a clone of.
type ext struct {
	guard *Guard
	gate  *http.Request
	p     access.Principal
}

// Admitted is the request behind the principal, for internal/caller.
func (x ext) Admitted() *http.Request { return x.gate }

func clonePrincipal(p *access.Principal) access.Principal {
	q := *p
	q.User, q.Rights = p.User.Clone(), slices.Clone(p.Rights)
	return q
}

func (g *Guard) log() *slog.Logger {
	if g.cfg.Logger != nil {
		return g.cfg.Logger
	}
	return slog.Default()
}
