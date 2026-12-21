package account

import (
	"github.com/cplieger/access"
)

// Client is what the transport knows about the caller, as data.
type Client struct {
	// Host is the request's Host header (r.Host) as the transport received
	// it, port included, for the setup rule. Empty when the transport has
	// none.
	Host string
	// Origin is the origin of the page the request came from, as its
	// browser names it in a ceremony: a passkey is offered only where the
	// relying party accepts it, the check every ceremony start makes. The
	// zero Origin offers none.
	Origin    access.Origin
	UserAgent string        // sanitised and capped before storage
	Device    access.Secret // the device cookie as presented; zero when absent
	// Presented is the hash of the session cookie the request carried
	// (access.CookieConfig.ReadCookie), zero when none: the session a full
	// sign-in replaces, whatever its user, and the browser session a
	// pending single sign-on link belongs to.
	Presented access.Hash
	// ClientAddr is the Authenticator's resolver's answer for the request;
	// account never reads a header.
	access.ClientAddr
}

// Actor is who performs an operation. The zero Actor is anonymous: the
// caller proved nothing yet (setup, invite acceptance, OIDC provisioning).
type Actor struct {
	channel   string
	principal access.Principal
	kind      actorKind
}

type actorKind int

const (
	actorAnonymous actorKind = iota
	actorPrincipal
	actorOutOfBand
)

// As is the actor of a request's principal.
func As(p access.Principal) Actor { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	return Actor{principal: p, kind: actorPrincipal}
}

// OutOfBand is an actor outside any request (an admin socket, a CLI);
// channel names it in events.
func OutOfBand(channel string) Actor {
	return Actor{channel: channel, kind: actorOutOfBand}
}

// Principal returns the actor's principal, and false for an out-of-band or
// the zero Actor.
func (a Actor) Principal() (access.Principal, bool) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	return a.principal, a.kind == actorPrincipal
}

// OutOfBandChannel returns the channel of an out-of-band actor, and false
// for any other.
func (a Actor) OutOfBandChannel() (string, bool) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	return a.channel, a.kind == actorOutOfBand
}

func (a Actor) isZero() bool      { return a.kind == actorAnonymous } //nolint:gocritic // hugeParam: as Principal
func (a Actor) isOutOfBand() bool { return a.kind == actorOutOfBand } //nolint:gocritic // hugeParam: as Principal

// outOfBandOnly is the head of an admin-channel verb, before any store
// call: any actor but an out-of-band one is refused for op. Its success is
// the operator that backs the verb's protected hash work.
func outOfBandOnly(op Operation, a Actor) (operator, error) { //nolint:gocritic // hugeParam: as Principal
	if a.isOutOfBand() {
		return operator{outOfBand: true}, nil
	}
	return operator{}, &PolicyError{Op: op, Reason: ReasonOutOfBandOnly}
}

// operator is outOfBandOnly's success: an out-of-band actor admitted.
type operator struct{ outOfBand bool }

func (o operator) backs() bool { return o.outOfBand }

// user returns a principal actor's user, never nil when ok.
func (a Actor) user() (u *access.User, ok bool) { //nolint:gocritic // hugeParam: as Principal
	if a.kind != actorPrincipal || a.principal.User == nil {
		return nil, false
	}
	return a.principal.User, true
}

// requireSession is the session-actor precondition every operation whose
// actor is a session runs before any read: only a session the built-in
// session verifier produced passes, answered as the liveSession that backs
// the operation's protected hash work. A key, a custom verifier's principal,
// a bypass principal and a session with no ID (a store breaking storage
// rule 17) get ErrSessionRequired, so every liveSession it answers backs.
func requireSession(p access.Principal) (liveSession, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if !p.IsSession() || p.User == nil || p.SessionID == "" {
		return liveSession{}, ErrSessionRequired
	}
	return liveSession{id: p.SessionID}, nil
}

// liveSession is requireSession's success: the session it admitted.
type liveSession struct{ id string }

func (l liveSession) backs() bool { return l.id != "" }

// eventActor is a's identity as events carry it.
func eventActor(a Actor) EventActor { //nolint:gocritic // hugeParam: as Principal
	switch a.kind {
	case actorPrincipal:
		ea := EventActor{SessionID: a.principal.SessionID, KeyID: a.principal.KeyID}
		if a.principal.User != nil {
			ea.UserID = a.principal.User.ID
		}
		return ea
	case actorOutOfBand:
		return EventActor{OutOfBand: a.channel}
	default:
		return EventActor{}
	}
}
