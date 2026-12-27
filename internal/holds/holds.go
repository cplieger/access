// Package holds is the registry of an access.Authenticator's held
// requests: what each counts against the per-credential cap, and the scans
// that end them. Package access owns the only public surface.
package holds

import (
	"context"
	"strconv"
	"sync"
)

// Entry is one held request.
type Entry struct {
	// Cancel ends the request's held context with its cause; a scan calls
	// it under the registry's lock, so it must not call back into it.
	Cancel context.CancelCauseFunc
	// Credential groups the entries one cap counts together.
	Credential string
	// UserID is the user the entry's principal acts as.
	UserID int64
	// ViaPrevious marks a key's entry held through its previous secret.
	ViaPrevious bool
}

// KeyCredential is the Credential of key id's entries, both secrets alike.
func KeyCredential(id int64) string { return "k:" + strconv.FormatInt(id, 10) }

// SessionCredential is the Credential of session id's entries.
func SessionCredential(id string) string { return "s:" + id }

// Of is the Registry of authn, an *access.Authenticator. Package access sets
// it at init.
var Of func(authn any) *Registry

// Registry holds the entries of one Authenticator. Its zero value is empty
// and ready.
type Registry struct {
	held    map[*Entry]struct{}
	perCred map[string]int
	mu      sync.Mutex
}

// Register adds e unless its credential already holds limit entries, and
// reports whether it did.
func (r *Registry) Register(e *Entry, limit int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.perCred[e.Credential] >= limit {
		return false
	}
	if r.held == nil {
		r.held, r.perCred = make(map[*Entry]struct{}), make(map[string]int)
	}
	r.held[e] = struct{}{}
	r.perCred[e.Credential]++
	return true
}

// Mark sets whether e is held through its key's previous secret.
func (r *Registry) Mark(e *Entry, viaPrevious bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e.ViaPrevious = viaPrevious
}

// Release removes e; releasing an entry not held does nothing.
func (r *Registry) Release(e *Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.remove(e)
}

// EndKey removes key id's entries, only those held through its previous
// secret when previousOnly is set, and cancels each with cause before it
// returns.
func (r *Registry) EndKey(id int64, previousOnly bool, cause error) {
	cred := KeyCredential(id)
	r.end(func(e *Entry) bool { return e.Credential == cred && (e.ViaPrevious || !previousOnly) }, cause)
}

// EndSessions removes the entries of the sessions ids and cancels each with
// cause before it returns.
func (r *Registry) EndSessions(ids []string, cause error) {
	if len(ids) == 0 {
		return
	}
	creds := make(map[string]bool, len(ids))
	for _, id := range ids {
		creds[SessionCredential(id)] = true
	}
	r.end(func(e *Entry) bool { return creds[e.Credential] }, cause)
}

// EndUser removes the entries acting as user id and cancels each with
// cause before it returns.
func (r *Registry) EndUser(id int64, cause error) {
	r.end(func(e *Entry) bool { return e.UserID == id }, cause)
}

// end removes every entry match reports and cancels it with cause. It holds
// r.mu, as Register does, so a scan and a registration never interleave.
func (r *Registry) end(match func(*Entry) bool, cause error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for e := range r.held {
		if match(e) {
			r.remove(e)
			e.Cancel(cause)
		}
	}
}

// remove deletes e and its place in its credential's count; r.mu is held.
func (r *Registry) remove(e *Entry) {
	if _, ok := r.held[e]; !ok {
		return
	}
	delete(r.held, e)
	r.perCred[e.Credential]--
	if r.perCred[e.Credential] == 0 {
		delete(r.perCred, e.Credential)
	}
}
