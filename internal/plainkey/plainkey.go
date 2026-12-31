// Package plainkey lets the gate and accesshttp ask an access.Authenticator which plain
// requests it reads, so they refuse every other before anything else runs. It imports
// nothing of access, so both can import it.
package plainkey

import "net/http"

// Taken reports whether r, a request over plain HTTP, carries one API key and comes from a
// client that access.Config.PlainKeys lets send it so; false over HTTPS, where nobody asks
// that. authn is an *access.Authenticator.
// Package access sets it at init.
var Taken func(authn any, r *http.Request) bool
