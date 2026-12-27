package ratelimit

import (
	"net/netip"
)

// Reservation is an admitted Attempt. Only the first of Succeed, Fail and
// Cancel acts; every later call does nothing.
type Reservation struct {
	l         *Limiter
	ip        netip.Addr
	id        uint64
	account   Account
	binding   Binding
	masked    bool // the account's window was full: r keeps no account and charged the IP alone
	settled   bool
	ipOmitted bool // the Attempt's OmitIP: r added no IP entry
}

// Succeed is for the step that completes a sign-in: it removes this
// reservation's own entries and forgives the settled failures in the
// succeeding account's bucket for this client (the device bucket for a
// valid device cookie, else the untrusted bucket). Attempts on that bucket
// still being checked stay counted, and it never touches other accounts'
// failures in the IP window. The device cookie is Limiter.DeviceCookie's.
// A masked reservation verified nothing, so it settles as Fail.
func (r *Reservation) Succeed() {
	if r.masked {
		r.Fail()
		return
	}
	r.settle(func() {
		r.removeIP()
		switch {
		case r.Trusted():
			r.deviceDimension().forgive(r.deviceKey(), r.id)
		case !r.account.isZero():
			r.l.account.forgive(r.account, r.id)
		}
	})
}

// Fail settles the reservation as the failure it already counts.
func (r *Reservation) Fail() {
	r.settle(func() {
		switch {
		case r.Trusted():
			r.deviceDimension().fail(r.deviceKey(), r.id)
		case !r.account.isZero():
			r.l.account.fail(r.account, r.id)
		}
	})
}

// Cancel removes this reservation's entries without crediting a success, so
// the attempt neither counts nor forgives and earlier failures stay. It is
// for a server-side refusal before anything was counted or verified (a hash
// permit refused), and for a correct first factor that did not sign in (a
// pending sign-in, or a refusal after it), except a sign-in the SSO mode
// refuses, which Fail settles as a wrong secret.
func (r *Reservation) Cancel() {
	r.settle(func() {
		r.removeIP()
		switch {
		case r.Trusted():
			r.deviceDimension().remove(r.deviceKey(), r.id)
		case !r.account.isZero():
			r.l.account.remove(r.account, r.id)
		}
	})
}

func (r *Reservation) removeIP() {
	if !r.ipOmitted {
		r.l.ip.remove(r.ip, r.id)
	}
}

// Trusted reports whether the attempt carried a valid device cookie for its
// account that its Attempt's Binding admits.
func (r *Reservation) Trusted() bool { return r.binding.Trusted() }

// Binding is the device trust r fixed, for the later steps of its sign-in
// to pass as their Attempt's Binding.
func (r *Reservation) Binding() Binding { return r.binding }

// deviceKey is r's device bucket key, meaningful only when r is trusted.
func (r *Reservation) deviceKey() deviceKey { return deviceKey{acct: r.account, id: r.binding.device} }

// deviceDimension is r's device bucket's dimension, meaningful only when r
// is trusted: a granted cookie's, or every other device cookie's.
func (r *Reservation) deviceDimension() *dimension[deviceKey] {
	if r.binding.granted {
		return r.l.granted
	}
	return r.l.device
}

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
