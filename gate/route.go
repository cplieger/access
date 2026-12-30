package gate

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/rightlist"
	"github.com/cplieger/access/internal/scopetoken"
)

// allowOrder is the methods a Route may have, in the order Allow lists them.
var allowOrder = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// rootPath is the one Path that may hold {$}: any other makes ServeMux
// redirect /foo to /foo/.
const rootPath = "/{$}"

// checkTable returns every reason New refuses cfg, routes and handlers,
// joined, or nil.
func checkTable(cfg *Config, routes []Route, handlers map[string]http.Handler) error {
	var errs []error
	if cfg.Authenticator == nil {
		errs = append(errs, errors.New("gate: New: nil Config.Authenticator"))
	}
	if cfg.Errors == nil {
		errs = append(errs, errors.New("gate: New: nil Config.Errors"))
	}
	names := make(map[string]bool, len(routes))
	patterns := make(map[string]bool, len(routes))
	for i := range routes {
		rt := &routes[i]
		if names[rt.Name] {
			errs = append(errs, fmt.Errorf("gate: New: two routes are named %q", rt.Name))
		}
		names[rt.Name] = true
		if pattern := rt.Method + " " + rt.Path; patterns[pattern] {
			errs = append(errs, fmt.Errorf("gate: New: two routes have %q", pattern))
		} else {
			patterns[pattern] = true
		}
		errs = append(errs, checkRoute(cfg.Authenticator, rt)...)
		if handlers[rt.Name] == nil {
			errs = append(errs, fmt.Errorf("gate: New: route %q has no handler", rt.Name))
		}
	}
	var stray []string
	for name := range handlers {
		if !names[name] {
			stray = append(stray, name)
		}
	}
	slices.Sort(stray)
	for _, name := range stray {
		errs = append(errs, fmt.Errorf("gate: New: handler %q has no route", name))
	}
	return errors.Join(errs...)
}

// checkRoute returns every way rt breaks Route's rules.
func checkRoute(authn *access.Authenticator, rt *Route) []error {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("gate: New: route %q: "+format, append([]any{rt.Name}, args...)...))
	}
	if rt.Name == "" {
		bad("no Name")
	}
	if !slices.Contains(allowOrder, rt.Method) {
		bad("method %q is not GET, POST, PUT, PATCH or DELETE", rt.Method)
	}
	if !validPath(rt.Path) {
		bad("path %q does not start with \"/\", is not clean, ends in \"/\", holds {$} below the root, or has a segment that does not percent-decode or decodes to \".\", \"..\" or text holding \"/\" or \"\\\"", rt.Path)
	}
	switch rt.Class {
	case Public:
		if rt.Right != "" {
			bad("a Public route asks for no right")
		}
	case Session, Key, Either:
	default:
		bad("class %d is not Public, Session, Key or Either", rt.Class)
	}
	switch {
	case rt.Right == "":
	case !scopetoken.Valid(rt.Right):
		bad("right %q is not one RFC 6750 scope-token", rt.Right)
	case rt.Right == access.RightOwner && rt.Class != Session:
		bad("right %q on a row that is not Session: only an owner's session has it", rt.Right)
	case authn != nil && !rightlist.Known(authn, rt.Right):
		bad("right %q is not in account.Config.Rights", rt.Right)
	}
	if rt.Passive && rt.Class == Public {
		bad("Passive on a Public route, which authenticates nothing")
	}
	return errs
}

func validPath(p string) bool {
	if p == rootPath {
		return true
	}
	return !strings.HasSuffix(p, "/") && canonical(p) && !strings.Contains(p, "{$}")
}

// canonical reports whether ServeMux serves escaped path p as it is, rather
// than redirecting to its cleaned form, and every segment of p percent-decodes
// to neither "." nor ".." (RFC 3986 section 5.2.4 removes them) nor text
// holding "/" or "\": ServeMux matches the escaped segment and hands a
// wildcard its decoded value, so /files/%2e%2e and /files/a%2Fb would reach
// /files/{name}.
func canonical(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	c := path.Clean(p)
	if c != "/" && strings.HasSuffix(p, "/") {
		c += "/"
	}
	if c != p {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		d, err := url.PathUnescape(seg)
		if err != nil || d == "." || d == ".." || strings.ContainsAny(d, `/\`) {
			return false
		}
	}
	return true
}

// crossChecked reports whether rt runs the cross-origin check: an unsafe
// method on a class that admits a session.
func crossChecked(rt *Route) bool {
	return rt.Method != http.MethodGet && (rt.Class == Session || rt.Class == Either)
}

// tableMethods is the methods routes use, in allowOrder.
func tableMethods(routes []Route) []string {
	var out []string
	for _, m := range allowOrder {
		if slices.ContainsFunc(routes, func(rt Route) bool { return rt.Method == m }) {
			out = append(out, m)
		}
	}
	return out
}
