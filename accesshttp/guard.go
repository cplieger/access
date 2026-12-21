package accesshttp

import (
	"net/http"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/admission"
)

// guard authenticates r for a class that authenticates and checks the
// class predicate through account's own helpers, so both layers admit the
// same principals, then records a key's use. It returns r with the context
// the route runs under; an Authenticate or RecordUse error comes back as an
// *authnError.
func (h *Handler) guard(r *http.Request, d *Descriptor) (*http.Request, access.Principal, error) {
	if d.Class == ClassPublic {
		return r, access.Principal{}, nil
	}
	r, p, err := admission.Authenticate(h.acct.Authenticator(), r, d.Passive)
	if err != nil {
		return r, access.Principal{}, &authnError{err: err}
	}
	if err := h.admit(d, p); err != nil {
		return r, p, err
	}
	if err := h.acct.Authenticator().RecordUse(r.Context(), p); err != nil {
		return r, p, &authnError{err: err}
	}
	return r, p, nil
}

// authnError is an error of admission's steps, which refusal answers by
// admission.Answer alone.
type authnError struct{ err error }

func (e *authnError) Error() string { return e.err.Error() }

func (e *authnError) Unwrap() error { return e.err }

func (h *Handler) admit(d *Descriptor, p access.Principal) error { //nolint:gocritic // hugeParam: the Principal Authenticate returned
	if d.FullSignIn && p.IsSession() {
		return h.acct.RequireRecentFullAuth(p)
	}
	switch d.Class {
	case ClassSession:
		if !p.IsSession() {
			return account.ErrSessionRequired
		}
	case ClassRecentAuth:
		if !p.IsSession() {
			return account.ErrSessionRequired
		}
		return h.acct.RequireRecentAuth(p)
	case ClassKeyScope:
		return h.acct.RequireKeyScope(p, d.Scope)
	case ClassKeyPermission:
		return h.acct.RequireKeyPermission(p, d.Scope)
	default:
	}
	return nil
}
