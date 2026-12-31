package ratelimit

import (
	"net/netip"
)

// Reservation is an admitted Attempt. Only the first of Succeed, Fail, FailUncounted and
// Cancel acts; every later call does nothing.
type Reservation struct {
	l       *Limiter
	ip      netip.Addr
	id      uint64
	account Account
	typed   Account // counted beside account, and in the whole app
	// proved is an attempt with a proof. It counts on typed and in the app only once it has
	// failed, when the oldest failure of a full window makes room: counted before, a right
	// password would show by one failure less.
	proved    bool
	binding   Binding
	masked    bool // the account's window was full: r keeps no account and charged the IP alone
	settled   bool
	ipOmitted bool // the Attempt's OmitIP, or a known browser's: r added no IP entry
}

// Succeed is for the step that completes a sign-in: it removes this
// reservation's own entries and forgives the settled failures in the
// succeeding account's window, unless it is a known browser's. Attempts on
// that window still being checked stay counted. A second step forgives the passwords
// of its account too, which the first step only cancelled. It never touches other
// accounts' failures in the IP window.
// A masked reservation verified nothing, so it settles as Fail.
func (r *Reservation) Succeed() {
	if r.masked {
		r.Fail()
		return
	}
	r.settle(func() {
		r.removeOwn()
		if r.inAccount() {
			r.l.account.forgive(r.account, r.id)
		}
		if r.inAccount() && r.account.step { // the sign-in began with a password
			r.l.account.forgive(UserKey(r.account.id), r.id)
		}
	})
}

// Fail settles the reservation as the failure it already counts.
func (r *Reservation) Fail() {
	r.settle(func() {
		if r.inAccount() {
			r.l.account.fail(r.account, r.id)
		}
		r.failTyped()
	})
}

// FailUncounted settles the reservation as a failure of its address and typed name that the
// account's window keeps no place for: the account did not look at it. Otherwise whoever
// tries on while it looks at nothing would keep its person out for as long as the window is.
func (r *Reservation) FailUncounted() {
	r.settle(func() {
		if r.inAccount() {
			r.l.account.remove(r.account, r.id)
		}
		r.failTyped()
	})
}

// failTyped counts r's failure on its typed name and in the app.
func (r *Reservation) failTyped() {
	switch {
	case r.typed.isZero():
	case r.proved:
		e := entry{at: r.l.now(), id: r.id}
		r.l.typed.push(r.typed, e)
		r.l.app.push(struct{}{}, e)
	default:
		r.l.typed.fail(r.typed, r.id)
		r.l.app.fail(struct{}{}, r.id)
	}
}

// Cancel removes this reservation's entries without crediting a success, so
// the attempt neither counts nor forgives and earlier failures stay. It is
// for a server-side refusal before anything was counted or verified (a hash
// permit refused), and for a correct first factor that did not sign in (a
// pending sign-in, or a refusal after it), except a sign-in the SSO mode
// refuses, which Fail settles as a wrong secret.
func (r *Reservation) Cancel() {
	r.settle(func() {
		r.removeOwn()
		if r.inAccount() {
			r.l.account.remove(r.account, r.id)
		}
	})
}

// removeOwn removes r's entries but for its account's.
func (r *Reservation) removeOwn() {
	if !r.ipOmitted {
		r.l.ip.remove(r.ip, r.id)
	}
	if !r.typed.isZero() {
		r.l.typed.remove(r.typed, r.id)
		r.l.app.remove(struct{}{}, r.id)
	}
}

// Known reports whether the attempt counts as its Browser's: it named one its
// Attempt's Binding admits.
func (r *Reservation) Known() bool { return r.binding.Known() }

// Binding is what r fixed for the later steps of its sign-in, to pass as their
// Attempt's Binding.
func (r *Reservation) Binding() Binding { return r.binding }

// inAccount reports whether r is counted in its account's window.
func (r *Reservation) inAccount() bool { return !r.Known() && !r.account.isZero() }

// Masked reports whether a MaskAccountLimit attempt found its account's
// window full and was admitted on the IP dimension alone.
func (r *Reservation) Masked() bool { return r.masked }

// settle runs f under the limiter's lock unless r is already settled.
func (r *Reservation) settle(f func()) {
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	if r.settled {
		return
	}
	r.settled = true
	f()
}
