// Package caller is the request behind a principal of accesswire's Guard, for
// the other packages of this module.
package caller

import (
	"context"
	"net/http"

	"github.com/cplieger/go/httpwire"
)

// Of is the request that a Guard admitted for ctx, its headers and Host as they
// were sent; false on a Public row and outside a request.
func Of(ctx context.Context) (*http.Request, bool) {
	x, ok := httpwire.PrincipalOf(ctx).Ext().(interface{ Admitted() *http.Request })
	if !ok {
		return nil, false
	}
	return x.Admitted(), true
}
