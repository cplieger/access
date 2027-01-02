// Package holds is the registry of an access.Authenticator's held
// requests: what each counts against the per-credential cap, and the scans
// that end them. Package access owns the only public surface.
package holds

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	// Since is [Registry.Now] before the request's credential was read, or 0
	// for a principal nobody read here.
	Since uint64
	// ViaPrevious marks a key's entry held through its previous secret.
	ViaPrevious bool
	// Unchecked marks an entry whose user access does not read again.
	Unchecked bool
}

const keyPrefix = "k:"

// KeyCredential is the Credential of key id's entries, both secrets alike.
func KeyCredential(id int64) string { return keyPrefix + strconv.FormatInt(id, 10) }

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
	ended   map[int64]lastEnd
	ends    atomic.Uint64
	mu      sync.Mutex
}

// lastEnd is which end last named a user: any, and one of the app's.
type lastEnd struct{ any, app uint64 }

// Now counts the ends of users so far, from 1.
func (r *Registry) Now() uint64 { return r.ends.Load() + 1 }

// Refusal is why Register added nothing.
type Refusal int

// The refusals.
const (
	Registered Refusal = iota
	Full               // the credential holds limit entries
	Ended              // the user's entries were ended after e.Since
)

// Register adds e, unless its credential already holds limit entries, or its
// user was ended after e.Since in a way no later check of e would see: by the
// app, or by anybody for an Unchecked entry.
func (r *Registry) Register(e *Entry, limit int) Refusal {
	r.mu.Lock()
	defer r.mu.Unlock()
	if last := r.ended[e.UserID]; e.Since > 0 && (last.app >= e.Since || e.Unchecked && last.any >= e.Since) {
		return Ended
	}
	if r.perCred[e.Credential] >= limit {
		return Full
	}
	if r.held == nil {
		r.held, r.perCred = make(map[*Entry]struct{}), make(map[string]int)
	}
	r.held[e] = struct{}{}
	r.perCred[e.Credential]++
	return Registered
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
// cause before it returns. byApp marks an end for the app's own rules.
func (r *Registry) EndUser(id int64, byApp bool, cause error) {
	r.endUser(id, byApp, func(*Entry) bool { return true }, cause)
}

// EndUserButKeys is EndUser for everything but the entries of user id's API keys.
func (r *Registry) EndUserButKeys(id int64, cause error) {
	r.endUser(id, false, func(e *Entry) bool { return !strings.HasPrefix(e.Credential, keyPrefix) }, cause)
}

func (r *Registry) endUser(id int64, byApp bool, match func(*Entry) bool, cause error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended == nil {
		r.ended = make(map[int64]lastEnd)
	}
	last := r.ended[id]
	last.any = r.ends.Add(1)
	if byApp {
		last.app = last.any
	}
	r.ended[id] = last
	r.endLocked(func(e *Entry) bool { return e.UserID == id && match(e) }, cause)
}

// end removes every entry match reports and cancels it with cause. It holds
// r.mu, as Register does, so a scan and a registration never interleave.
func (r *Registry) end(match func(*Entry) bool, cause error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.endLocked(match, cause)
}

func (r *Registry) endLocked(match func(*Entry) bool, cause error) {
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
