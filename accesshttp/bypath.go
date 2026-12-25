package accesshttp

import (
	"context"
	"net/http"
	"slices"
	"strings"
)

// allowKey carries the Allow value ByPath computed for a request's path.
type allowKey struct{}

// ByPath groups rs by Path, for a router that matches paths only, such as
// a ServeMux pattern with no method, so access answers every method itself
// (the README's mount). Each path's handler serves the route of the
// request's method, HEAD the GET route that answers it, and answers any
// other method 405 method_not_allowed with every method the path serves in
// Allow (RFC 9110 sec. 15.5.6), after the plain refusal of the path's
// first route.
func ByPath(rs []Route) map[string]http.Handler {
	paths := map[string][]int{}
	for i := range rs {
		paths[rs[i].Path] = append(paths[rs[i].Path], i)
	}
	out := make(map[string]http.Handler, len(paths))
	for path, group := range paths {
		served := make([][]string, len(group))
		var methods []string
		for j, i := range group {
			served[j] = methodsOf(&rs[i])
			methods = append(methods, served[j]...)
		}
		slices.Sort(methods)
		allow := strings.Join(slices.Compact(methods), ", ")
		handlers := make([]http.Handler, len(group))
		for j, i := range group {
			handlers[j] = rs[i].Handler
		}
		out[path] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r = r.WithContext(context.WithValue(r.Context(), allowKey{}, allow))
			for j := range handlers {
				if slices.Contains(served[j], r.Method) {
					handlers[j].ServeHTTP(w, r)
					return
				}
			}
			handlers[0].ServeHTTP(w, r)
		})
	}
	return out
}

// methodsOf is the methods rt serves: its spec's, or its Method alone.
func methodsOf(rt *Route) []string {
	for i := range specs {
		if specs[i].name == rt.Name {
			return specs[i].allow()
		}
	}
	return []string{rt.Method}
}
