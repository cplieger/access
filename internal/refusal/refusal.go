// Package refusal writes one refusal the way [access.ErrorWriter]'s contract
// promises, for every tree that answers through one.
package refusal

import (
	"net/http"
	"strconv"
	"time"

	"github.com/cplieger/access"
)

// Write sets Cache-Control: no-store, a's challenge for e,
// and, when e.RetryAfter is set, Retry-After in whole seconds rounded up;
// then it hands e to write.
func Write(w http.ResponseWriter, r *http.Request, a *access.Authenticator, write access.ErrorWriter, e access.Error) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	a.Challenge(h, e)
	if e.RetryAfter > 0 {
		h.Set("Retry-After", strconv.FormatInt(int64((e.RetryAfter-1)/time.Second)+1, 10))
	}
	write(w, r, e)
}
